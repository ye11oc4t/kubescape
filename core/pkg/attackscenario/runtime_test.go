package attackscenario

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func TestKubescapeRuntimeFailsClosedWithoutSession(t *testing.T) {
	runtime := NewKubescapeRuntime(nil)
	got := runtime.Evaluate("rbac.can", map[string]any{})
	if got.Value != Unknown || got.Status != StatusInputMissing {
		t.Fatalf("nil session result = %+v, want UNKNOWN/INPUT_MISSING", got)
	}
	if domain := runtime.Domain("network.podPairs", 100); domain.Complete {
		t.Fatalf("nil session domain unexpectedly complete: %+v", domain)
	}
}

func TestKubescapeRuntimeRBACCanUsesCollectedRules(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "team", "name": "widget-writer"},
		"rules": []any{map[string]any{
			"apiGroups": []any{"apps.example.io"}, "resources": []any{"widgets"}, "verbs": []any{"create"},
		}},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "team", "name": "actor-writes"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "widget-writer"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "actor", "namespace": "team"}},
	})
	session := testSession(actor, role, binding)
	markListed(session, rbacRequirements...)
	runtime := NewKubescapeRuntime(session)
	domain := runtime.Domain("rbac.subjects", 100)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("rbac subject domain = %+v", domain)
	}
	got := runtime.Evaluate("rbac.can", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
		"verb":    "create", "resource": map[string]any{"group": "apps.example.io", "resource": "widgets"}, "namespace": "team",
	})
	if got.Value != True {
		t.Fatalf("rbac.can = %+v, want TRUE", got)
	}
}

func TestKubescapeRuntimeNetworkAndTokenUseCollectedPods(t *testing.T) {
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "app"},
	})
	source := testPod("source", "10.0.0.10")
	target := testPod("target", "10.0.0.11")
	session := testSession(namespace, serviceAccount, source, target)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement, serviceAccountRequirement)
	runtime := NewKubescapeRuntime(session)
	domain := runtime.Domain("network.podPairs", 100)
	if !domain.Complete || len(domain.Values) != 2 {
		t.Fatalf("pod-pair domain = %+v", domain)
	}
	flow := domain.Values[0].(map[string]any)
	network := runtime.Evaluate("network.reaches", map[string]any{
		"source": flow["source"], "target": flow["target"], "port": 443, "protocol": "TCP",
	})
	if network.Value != True {
		t.Fatalf("network.reaches = %+v, want TRUE", network)
	}
	token := runtime.Evaluate("identity.token", map[string]any{"workload": resourceValue(target)})
	if token.Value != True {
		t.Fatalf("identity.token = %+v, want TRUE", token)
	}
}

func TestNetworkPodPairDomainHonorsLimitBeforeAllocation(t *testing.T) {
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "app"},
	})
	session := testSession(namespace, serviceAccount, testPod("a", "10.0.0.1"), testPod("b", "10.0.0.2"), testPod("c", "10.0.0.3"))
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement, serviceAccountRequirement)
	runtime := NewKubescapeRuntime(session)
	domain := runtime.Domain("network.podPairs", 2)
	if len(domain.Values) != 2 || !domain.Truncated || !domain.Complete {
		t.Fatalf("pod-pair domain = %+v, want two known values plus truncation", domain)
	}
}

func TestKubescapeRuntimeStaticMirrorPodHasNoServiceAccountToken(t *testing.T) {
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "kube-system", "name": "default"},
	})
	mirror := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{
			"namespace": "kube-system", "name": "kube-apiserver-node",
			"annotations": map[string]any{"kubernetes.io/config.mirror": "sha256:fixture"},
		},
		"spec": map[string]any{
			"containers": []any{map[string]any{"name": "kube-apiserver", "image": "example.invalid/apiserver"}},
		},
	})
	session := testSession(serviceAccount, mirror)
	markListed(session, podRequirement, serviceAccountRequirement)
	runtime := NewKubescapeRuntime(session)

	got := runtime.Evaluate("identity.token", map[string]any{"workload": resourceValue(mirror)})
	if got.Value != False || got.Status != StatusEvaluated || got.Reason != "static_pod_has_no_service_account" {
		t.Fatalf("identity.token = %+v, want FALSE/EVALUATED/static_pod_has_no_service_account", got)
	}
	if len(got.Evidence) != 1 {
		t.Fatalf("identity.token evidence = %#v, want one workload reference", got.Evidence)
	}
}

func TestStaticMirrorPodDetectionRequiresPodKind(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{
			"namespace": "team", "name": "not-a-pod",
			"annotations": map[string]any{"kubernetes.io/config.mirror": "fixture"},
		},
	})
	if isStaticMirrorPod(service) {
		t.Fatal("mirror annotation on a non-Pod must not imply static Pod semantics")
	}
}

func TestKubescapeRuntimeCRDSchemaField(t *testing.T) {
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "widgets.apps.example.io"},
		"spec": map[string]any{
			"group": "apps.example.io", "scope": "Namespaced",
			"names": map[string]any{"kind": "Widget", "plural": "widgets"},
			"versions": []any{map[string]any{
				"name": "v1", "served": true, "storage": true,
				"schema": map[string]any{"openAPIV3Schema": map[string]any{
					"type": "object", "properties": map[string]any{
						"spec": map[string]any{"type": "object", "properties": map[string]any{
							"secretRef": map[string]any{"type": "object", "properties": map[string]any{
								"namespace": map[string]any{"type": "string"},
							}},
						}},
					},
				}},
			}},
		},
	})
	session := testSession(crd)
	markListed(session, crdRequirement)
	runtime := NewKubescapeRuntime(session)
	domain := runtime.Domain("crd.namespacedKinds", 100)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("CRD domain = %+v", domain)
	}
	got := runtime.Evaluate("crd.schemaField", map[string]any{"kind": domain.Values[0], "match": "secretRef.namespace"})
	if got.Value != True {
		t.Fatalf("crd.schemaField = %+v, want TRUE", got)
	}
}

func TestCRDOpenSchemaKeepsAbsentFieldUnknown(t *testing.T) {
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "widgets.apps.example.io"},
		"spec": map[string]any{
			"group": "apps.example.io", "scope": "Namespaced",
			"names": map[string]any{"kind": "Widget", "plural": "widgets"},
			"versions": []any{map[string]any{
				"name": "v1", "served": true, "storage": true,
				"schema": map[string]any{"openAPIV3Schema": map[string]any{
					"type": "object", "x-kubernetes-preserve-unknown-fields": true,
				}},
			}},
		},
	})
	session := testSession(crd)
	markListed(session, crdRequirement)
	runtime := NewKubescapeRuntime(session)
	domain := runtime.Domain("crd.namespacedKinds", 100)
	got := runtime.Evaluate("crd.schemaField", map[string]any{"kind": domain.Values[0], "match": "secretRef.namespace"})
	if got.Value != Unknown || got.Reason != "crd_schema_permits_unknown_fields" {
		t.Fatalf("crd.schemaField = %+v, want UNKNOWN for an open schema", got)
	}
}

func TestPolicyRuleAllowsNamedResourcesWithoutOverclaiming(t *testing.T) {
	verbs, groups, resources, names := []string{"get"}, []string{""}, []string{"secrets"}, []string{"operator-token"}
	base, allowed := policyRuleAllows(verbs, groups, resources, names, "get", "", "secrets", "")
	if !base || allowed {
		t.Fatalf("unnamed query = base %v allowed %v, want matching but unresolved resourceName", base, allowed)
	}
	base, allowed = policyRuleAllows(verbs, groups, resources, names, "get", "", "secrets", "operator-token")
	if !base || !allowed {
		t.Fatalf("named query = base %v allowed %v, want allowed", base, allowed)
	}
}

func TestKubescapeRuntimeExposedServiceWithFailedControl(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{
			"type": "LoadBalancer", "clusterIP": "10.96.0.10",
			"ports": []any{map[string]any{"port": 443, "protocol": "TCP"}},
		},
	})
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	session := testSession(service, namespace)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-test", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		},
	}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := NewKubescapeRuntime(session)
	domain := runtime.Domain("posture.serviceControls", 100)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("service-control domain = %+v", domain)
	}
	finding := domain.Values[0].(map[string]any)
	posture := runtime.Evaluate("posture.controlFailed", map[string]any{
		"control_id": finding["control_id"], "resource_id": finding["resource_id"],
	})
	if posture.Value != True {
		t.Fatalf("posture.controlFailed = %+v, want TRUE", posture)
	}
	exposed := runtime.Evaluate("exposure.service", map[string]any{"service": finding["service"]})
	if exposed.Value != True {
		t.Fatalf("exposure.service = %+v, want TRUE", exposed)
	}
}

func TestPostureDomainPreservesKnownFailuresButMarksCoverageIncomplete(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
	})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-known-failure", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		},
	}
	session.ScanCoverage.NotEvaluatedControls = []cautils.NotEvaluatedControl{{ControlID: "C-missing"}}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := NewKubescapeRuntime(session)

	domain := runtime.Domain("posture.serviceControls", 100)
	if domain.Complete || domain.Reason != "posture_controls_not_evaluated" || len(domain.Values) != 1 {
		t.Fatalf("posture domain = %+v, want one known failure plus incomplete coverage", domain)
	}
}

func testPod(name, ip string) workloadinterface.IMetadata {
	return testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "team", "name": name, "labels": map[string]any{"app": name}},
		"spec": map[string]any{
			"serviceAccountName": "app", "automountServiceAccountToken": true,
			"containers": []any{map[string]any{"name": "app", "image": "example.invalid/app"}},
		},
		"status": map[string]any{"podIP": ip, "podIPs": []any{map[string]any{"ip": ip}}},
	})
}

func testResource(object map[string]any) workloadinterface.IMetadata {
	return workloadinterface.NewWorkloadObj(object)
}

func testSession(resources ...workloadinterface.IMetadata) *cautils.OPASessionObj {
	all := make(map[string]workloadinterface.IMetadata, len(resources))
	for _, resource := range resources {
		all[resource.GetID()] = resource
	}
	return &cautils.OPASessionObj{AllResources: all, ListedGVRs: map[string]bool{}}
}

func TestKubescapeRuntimeVulnerabilityProviderIsInjectedNotCollected(t *testing.T) {
	pod := testPod("target", "10.0.0.11")
	session := testSession(pod)
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{Vulnerabilities: fixtureVulnerabilitySource{
		observation: VulnerabilityObservation{
			Findings: []VulnerabilityFinding{{ID: "CVE-TEST-3", Severity: "Critical"}}, Complete: true,
		},
	}})
	got := runtime.Evaluate("vulnerability.workload", map[string]any{
		"workload": resourceValue(pod), "min_severity": "Critical",
	})
	if got.Value != True {
		t.Fatalf("vulnerability.workload = %+v, want TRUE", got)
	}
}

func markListed(session *cautils.OPASessionObj, requirements ...gvrRequirement) {
	for _, requirement := range requirements {
		prefix := requirement.group
		if prefix == "" {
			prefix = ""
		}
		session.ListedGVRs[prefix+"/v1/"+requirement.resource] = true
	}
}
