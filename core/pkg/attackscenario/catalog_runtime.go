package attackscenario

import (
	"maps"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
)

const maxAttackScenarioCatalogNodes = 16384

var (
	mutatingPolicyRequirement        = gvrRequirement{"admissionregistration.k8s.io", "mutatingadmissionpolicies"}
	mutatingPolicyBindingRequirement = gvrRequirement{"admissionregistration.k8s.io", "mutatingadmissionpolicybindings"}
	mutatingWebhookRequirement       = gvrRequirement{"admissionregistration.k8s.io", "mutatingwebhookconfigurations"}
	deploymentRequirement            = gvrRequirement{"apps", "deployments"}
	statefulSetRequirement           = gvrRequirement{"apps", "statefulsets"}
	daemonSetRequirement             = gvrRequirement{"apps", "daemonsets"}
	replicaSetRequirement            = gvrRequirement{"apps", "replicasets"}
	cronJobRequirement               = gvrRequirement{"batch", "cronjobs"}
	jobRequirement                   = gvrRequirement{"batch", "jobs"}
	apiServiceRequirement            = gvrRequirement{"apiregistration.k8s.io", "apiservices"}
	secretRequirement                = gvrRequirement{"", "secrets"}
	configMapRequirement             = gvrRequirement{"", "configmaps"}
	gatewayRequirement               = gvrRequirement{"gateway.networking.k8s.io", "gateways"}
)

func (r *KubescapeRuntime) requireCatalogScope() *FactResult {
	if complete, reason := r.scopeComplete(); !complete {
		result := unknownFact(reason, map[string]any{})
		return &result
	}
	if len(r.resources) > maxAttackScenarioCatalogNodes {
		result := unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		return &result
	}
	return nil
}

func (r *KubescapeRuntime) requireCatalogResources(provider string, requirements ...gvrRequirement) *FactResult {
	if result := r.requireCatalogScope(); result != nil {
		return result
	}
	if readiness := r.require(provider, requirements...); readiness.Status != ProviderReady {
		result := unknownFact(readiness.Reason, map[string]any{"fact": provider})
		return &result
	}
	return nil
}

func (r *KubescapeRuntime) evaluateAnySubjectAllows(args map[string]any) FactResult {
	query, ok := parseRBACPermissionQuery(args)
	if !ok {
		return invalidFact("invalid_rbac_query")
	}
	if result := r.requireCatalogScope(); result != nil {
		return *result
	}
	type grant struct {
		roleRef   rbacv1.RoleRef
		namespace string
		subject   rbacgraph.Subject
	}
	grants := map[string]grant{}
	add := func(bindingNamespace string, roleRef rbacv1.RoleRef, raw rbacv1.Subject) {
		if query.scope == "cluster" && bindingNamespace != "" {
			return
		}
		if query.namespace != "" && bindingNamespace != "" && bindingNamespace != query.namespace {
			return
		}
		namespace := raw.Namespace
		if raw.Kind == "ServiceAccount" && namespace == "" {
			namespace = bindingNamespace
		}
		subject, ok := parseSubject(map[string]any{"kind": raw.Kind, "namespace": namespace, "name": raw.Name})
		if !ok {
			return
		}
		key := roleRef.Kind + "/" + bindingNamespace + "/" + roleRef.Name
		if _, exists := grants[key]; !exists {
			grants[key] = grant{roleRef: roleRef, namespace: bindingNamespace, subject: subject}
		}
	}
	subjectInventoryIncomplete := !r.visitCatalogRBACSubjectEntries(func(bindingNamespace string, roleRef rbacv1.RoleRef, subject rbacv1.Subject) {
		add(bindingNamespace, roleRef, subject)
	})
	keys := make([]string, 0, len(grants))
	for key := range grants {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	roles := make(map[string]*rbacv1.Role, len(r.inputs.Roles))
	for i := range r.inputs.Roles {
		role := &r.inputs.Roles[i]
		roles[role.Namespace+"/"+role.Name] = role
	}
	clusterRoles := make(map[string]*rbacv1.ClusterRole, len(r.inputs.ClusterRoles))
	for i := range r.inputs.ClusterRoles {
		role := &r.inputs.ClusterRoles[i]
		clusterRoles[role.Name] = role
	}
	var nameLimited bool
	remaining := maxAttackScenarioCatalogNodes
	rulesIncomplete := false
	for i, key := range keys {
		grant := grants[key]
		var rules []rbacv1.PolicyRule
		switch grant.roleRef.Kind {
		case "Role":
			if role := roles[grant.namespace+"/"+grant.roleRef.Name]; role != nil {
				rules = role.Rules
			}
		case "ClusterRole":
			if role := clusterRoles[grant.roleRef.Name]; role != nil {
				rules = role.Rules
			}
		}
		quota := fairCatalogQuota(remaining, len(keys)-i)
		used := 0
		for _, rule := range rules {
			cost := 1 + len(rule.Verbs) + len(rule.APIGroups) + len(rule.Resources) + len(rule.ResourceNames)
			if cost > quota-used {
				rulesIncomplete = true
				used = quota
				break
			}
			used += cost
			if query.scope == "cluster" && grant.namespace != "" {
				continue
			}
			if query.namespace != "" && grant.namespace != "" && grant.namespace != query.namespace {
				continue
			}
			baseMatch, nameMatch := policyRuleAllows(
				rule.Verbs, rule.APIGroups, rule.Resources, rule.ResourceNames,
				query.verb, query.group, query.resource, query.resourceName,
			)
			if baseMatch && nameMatch {
				return trueFact("rbac_subject_rule_allows", []any{map[string]any{
					"subject": grant.subject.String(), "verb": query.verb, "apiGroup": query.group,
					"resource": query.resource, "namespace": grant.namespace,
				}})
			}
			if baseMatch && query.resourceName == "" && len(rule.ResourceNames) > 0 {
				nameLimited = true
			}
		}
		remaining -= used
	}
	if subjectInventoryIncomplete {
		return unknownFact("rbac_subject_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if nameLimited {
		return unknownFact("rbac_resource_name_required", map[string]any{})
	}
	if rulesIncomplete {
		return unknownFact("rbac_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	return falseFact("rbac_subject_rule_not_found")
}

type catalogRBACSubjectBinding struct {
	key       string
	namespace string
	roleRef   rbacv1.RoleRef
	subjects  []rbacv1.Subject
}

// visitCatalogRBACSubjectEntries bounds actual binding-entry traversal and
// deduplication work, not only the number of unique subjects retained. A
// deterministic fair share keeps one early wide binding from hiding later
// bindings that can conclusively satisfy an existential query.
func (r *KubescapeRuntime) visitCatalogRBACSubjectEntries(visit func(string, rbacv1.RoleRef, rbacv1.Subject)) bool {
	if len(r.inputs.RoleBindings) > maxAttackScenarioCatalogNodes ||
		len(r.inputs.ClusterRoleBindings) > maxAttackScenarioCatalogNodes-len(r.inputs.RoleBindings) {
		return false
	}
	bindingCount := len(r.inputs.RoleBindings) + len(r.inputs.ClusterRoleBindings)
	bindings := make([]catalogRBACSubjectBinding, 0, bindingCount)
	for i := range r.inputs.RoleBindings {
		binding := &r.inputs.RoleBindings[i]
		bindings = append(bindings, catalogRBACSubjectBinding{
			key: "RoleBinding/" + binding.Namespace + "/" + binding.Name, namespace: binding.Namespace, roleRef: binding.RoleRef, subjects: binding.Subjects,
		})
	}
	for i := range r.inputs.ClusterRoleBindings {
		binding := &r.inputs.ClusterRoleBindings[i]
		bindings = append(bindings, catalogRBACSubjectBinding{
			key: "ClusterRoleBinding//" + binding.Name, roleRef: binding.RoleRef, subjects: binding.Subjects,
		})
	}
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].key < bindings[j].key })

	total := 0
	complete := true
	for _, binding := range bindings {
		if len(binding.subjects) > maxAttackScenarioCatalogNodes-total {
			complete = false
			break
		}
		total += len(binding.subjects)
	}
	remaining := maxAttackScenarioCatalogNodes
	for i, binding := range bindings {
		count := len(binding.subjects)
		if !complete {
			quota := fairCatalogQuota(remaining, len(bindings)-i)
			if count > quota {
				count = quota
			}
		}
		for _, subject := range binding.subjects[:count] {
			visit(binding.namespace, binding.roleRef, subject)
		}
		remaining -= count
	}
	return complete
}

func (r *KubescapeRuntime) evaluateAdmissionMutationConfigured(args map[string]any) FactResult {
	mechanism, ok := stringArg(args, "mechanism")
	if !ok {
		return invalidFact("invalid_admission_mechanism")
	}
	switch mechanism {
	case "native-policy":
		if result := r.requireCatalogResources("admission.mutationConfigured", mutatingPolicyRequirement, mutatingPolicyBindingRequirement); result != nil {
			return *result
		}
		remaining := maxAttackScenarioCatalogNodes
		policyResources, complete := r.catalogResourcesBounded("MutatingAdmissionPolicy", "admissionregistration.k8s.io", &remaining)
		if !complete {
			return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		bindings, complete := r.catalogResourcesBounded("MutatingAdmissionPolicyBinding", "admissionregistration.k8s.io", &remaining)
		if !complete {
			return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		type nativeMutationPolicy struct {
			resource workloadinterface.IMetadata
			rules    []admissionWorkloadRule
		}
		policies := make(map[string]nativeMutationPolicy, len(policyResources))
		policyTargetUnknown := make(map[string]bool, len(policyResources))
		inventoryIncomplete := false
		for _, resource := range policyResources {
			mutations, found, err := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec", "mutations")
			if err == nil && found {
				values, ok := mutations.([]any)
				if !ok || len(values) == 0 {
					continue
				}
				applies, conclusive, withinBudget := admissionMatchConditionsApply(resource.GetObject(), &remaining, "spec", "matchConditions")
				if !withinBudget {
					inventoryIncomplete = true
					continue
				}
				if !applies {
					if !conclusive {
						policyTargetUnknown[resource.GetName()] = true
					}
					continue
				}
				rules, conclusive, withinBudget := admissionResourceRulesWorkloadConstraints(
					resource.GetObject(), &remaining, false, "spec", "matchConstraints", "resourceRules",
				)
				if !withinBudget {
					inventoryIncomplete = true
					continue
				}
				if len(rules) > 0 && conclusive {
					policies[resource.GetName()] = nativeMutationPolicy{resource: resource, rules: rules}
				} else if !conclusive {
					policyTargetUnknown[resource.GetName()] = true
				}
			}
		}
		targetUnknown := false
		for _, binding := range bindings {
			name, found, err := unstructured.NestedString(binding.GetObject(), "spec", "policyName")
			if err != nil || !found {
				continue
			}
			policy, found := policies[name]
			if !found {
				targetUnknown = targetUnknown || policyTargetUnknown[name]
				continue
			}
			bindingRules, conclusive, withinBudget := admissionResourceRulesWorkloadConstraints(
				binding.GetObject(), &remaining, true, "spec", "matchResources", "resourceRules",
			)
			if !withinBudget {
				inventoryIncomplete = true
				continue
			}
			selectors, selectorsConclusive, selectorsComplete := admissionSelectorConstraintsForPair(policy.resource.GetObject(), binding.GetObject(), &remaining)
			if !selectorsComplete {
				inventoryIncomplete = true
				continue
			}
			if !selectorsConclusive {
				targetUnknown = true
				continue
			}
			parametersMatch, parametersConclusive := r.admissionParametersAvailable(policy.resource, binding)
			if !parametersConclusive {
				targetUnknown = true
				continue
			}
			if !parametersMatch {
				continue
			}
			overlap, overlapComplete := admissionWorkloadRulesOverlapWithSelectors(policy.rules, bindingRules, selectors, &remaining)
			if !overlapComplete {
				inventoryIncomplete = true
				continue
			}
			if len(bindingRules) > 0 && conclusive && overlap {
				return trueFact("native_mutation_policy_bound", []any{catalogEvidence(policy.resource), catalogEvidence(binding)})
			}
			targetUnknown = targetUnknown || !conclusive
		}
		if inventoryIncomplete {
			return unknownFact("admission_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		if targetUnknown {
			return unknownFact("admission_workload_target_unverified", map[string]any{"mechanism": mechanism})
		}
		return falseFact("native_mutation_policy_not_bound")
	case "webhook":
		if result := r.requireCatalogResources("admission.mutationConfigured", mutatingWebhookRequirement); result != nil {
			return *result
		}
		remaining := maxAttackScenarioCatalogNodes
		resources, complete := r.catalogResourcesBounded("MutatingWebhookConfiguration", "admissionregistration.k8s.io", &remaining)
		if !complete {
			return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		inventoryIncomplete := false
		targetUnknown := false
		for i, resource := range resources {
			quota := fairCatalogQuota(remaining, len(resources)-i)
			resourceRemaining := quota
			webhooks, found, complete := nestedSliceNoCopyBounded(resource.GetObject(), &resourceRemaining, "webhooks")
			if !complete {
				remaining -= quota
				inventoryIncomplete = true
				continue
			}
			if !found {
				remaining -= quota - resourceRemaining
				continue
			}
			resourceComplete := true
			for _, rawWebhook := range webhooks {
				webhook, ok := rawWebhook.(map[string]any)
				if !ok {
					continue
				}
				applies, conclusive, complete := admissionMatchConditionsApply(webhook, &resourceRemaining, "matchConditions")
				if !complete {
					resourceComplete = false
					break
				}
				if !applies {
					if !conclusive {
						targetUnknown = true
					}
					continue
				}
				rules, _, complete := nestedSliceNoCopyBounded(webhook, &resourceRemaining, "rules")
				if !complete {
					resourceComplete = false
					break
				}
				for _, rawRule := range rules {
					rule, ok := rawRule.(map[string]any)
					if !ok {
						continue
					}
					operations, ok := stringValuesBounded(rule["operations"], &resourceRemaining)
					if !ok {
						resourceComplete = false
						break
					}
					groups, ok := stringValuesBounded(rule["apiGroups"], &resourceRemaining)
					if !ok {
						resourceComplete = false
						break
					}
					apiResources, ok := stringValuesBounded(rule["resources"], &resourceRemaining)
					if !ok {
						resourceComplete = false
						break
					}
					if scope, present := rule["scope"]; present {
						text, ok := scope.(string)
						if !ok || (text != "" && text != "*" && text != "Namespaced" && text != "Cluster") {
							targetUnknown = true
							continue
						}
						if text == "Cluster" {
							continue
						}
					}
					if admissionRuleTargetsWorkload(operations, groups, apiResources) {
						return trueFact("mutating_webhook_targets_workloads", []any{catalogEvidence(resource)})
					}
				}
				if !resourceComplete {
					break
				}
			}
			if !resourceComplete {
				remaining -= quota
				inventoryIncomplete = true
				continue
			}
			remaining -= quota - resourceRemaining
		}
		if inventoryIncomplete {
			return unknownFact("admission_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		if targetUnknown {
			return unknownFact("admission_workload_target_unverified", map[string]any{"mechanism": mechanism})
		}
		return falseFact("mutating_webhook_not_found")
	default:
		return invalidFact("invalid_admission_mechanism")
	}
}

func (r *KubescapeRuntime) evaluateWorkloadTemplateCapability(args map[string]any) FactResult {
	mode, ok := stringArg(args, "mode")
	if !ok {
		return invalidFact("invalid_workload_capability_mode")
	}
	var requirements []gvrRequirement
	var kinds []string
	switch mode {
	case "scheduled", "scheduled-secret-reader":
		requirements, kinds = []gvrRequirement{cronJobRequirement}, []string{"CronJob"}
	case "multinode", "multinode-secret-reader":
		requirements, kinds = []gvrRequirement{daemonSetRequirement}, []string{"DaemonSet"}
	case "controller-secret-reader":
		requirements = []gvrRequirement{deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement}
		kinds = []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}
	case "static-manifest-writer", "host-control":
		requirements = []gvrRequirement{podRequirement, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement, jobRequirement}
		kinds = []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "CronJob", "Job"}
	default:
		return invalidFact("invalid_workload_capability_mode")
	}
	kindGroups := make(map[string]string, len(kinds))
	for i, kind := range kinds {
		kindGroups[kind] = requirements[i].group
	}
	if strings.Contains(mode, "secret-reader") {
		requirements = append(requirements, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	}
	if result := r.requireCatalogResources("workload.templateCapability", requirements...); result != nil {
		return *result
	}
	if strings.Contains(mode, "secret-reader") && !r.providerReady("rbac.directlyAllows") {
		state := r.readiness["rbac.directlyAllows"]
		return unknownFact(state.Reason, map[string]any{"fact": "rbac.directlyAllows"})
	}
	remaining := maxAttackScenarioCatalogNodes
	resources, complete := r.catalogResourcesByKindGroupsBounded(kindGroups, &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	rulesIncomplete := false
	var podSpecUncertainty *FactResult
	staticManifestMountUnresolved := false
	for i, resource := range resources {
		spec, ok := workloadPodSpec(resource)
		if !ok {
			if podSpecUncertainty == nil {
				result := unknownFact("workload_pod_spec_unavailable", map[string]any{"workload": resourceValue(resource)})
				podSpecUncertainty = &result
			}
			continue
		}
		matched := false
		switch mode {
		case "scheduled", "multinode":
			matched = true
		case "scheduled-secret-reader", "multinode-secret-reader", "controller-secret-reader":
			quota := fairCatalogQuota(remaining, len(resources)-i)
			var used int
			var complete bool
			matched, used, complete = r.templateServiceAccountReadsSecrets(resource.GetNamespace(), spec, quota)
			if !complete {
				remaining -= quota
				rulesIncomplete = true
				continue
			}
			remaining -= used
		case "static-manifest-writer":
			var unresolved bool
			matched, unresolved = templateWritesStaticManifest(spec)
			staticManifestMountUnresolved = staticManifestMountUnresolved || unresolved
		case "host-control":
			matched = templateHasHostControl(spec)
		}
		if matched {
			return trueFact("workload_template_capability_present", []any{catalogEvidence(resource)})
		}
	}
	if rulesIncomplete {
		return unknownFact("rbac_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if podSpecUncertainty != nil {
		return *podSpecUncertainty
	}
	if staticManifestMountUnresolved {
		return unknownFact("static_manifest_mount_subpath_unresolved", map[string]any{})
	}
	if (mode == "static-manifest-writer" || mode == "host-control") && !r.podInventoryComplete {
		return unknownFact("pod_inventory_completeness_unverified", map[string]any{})
	}
	return falseFact("workload_template_capability_not_found")
}

func (r *KubescapeRuntime) evaluateExposedServiceWithBackend(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("exposure.serviceWithBackend", serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement); result != nil {
		return *result
	}
	remaining := maxAttackScenarioCatalogNodes
	pods, complete := r.catalogResourcesBounded("Pod", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	podsByNamespace := make(map[string][]workloadinterface.IMetadata)
	for _, pod := range pods {
		podsByNamespace[pod.GetNamespace()] = append(podsByNamespace[pod.GetNamespace()], pod)
	}
	var exposureUnknown bool
	services, complete := r.catalogResourcesBounded("Service", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	exposureCandidates := 0
	for _, resource := range r.resources {
		if resource == nil {
			continue
		}
		if (resource.GetKind() == "Ingress" && isAPIGroup(resource, "networking.k8s.io")) ||
			((resource.GetKind() == "HTTPRoute" || resource.GetKind() == "GRPCRoute") && isAPIGroup(resource, "gateway.networking.k8s.io")) {
			exposureCandidates++
		}
	}
	if len(services) > 0 && exposureCandidates > remaining/len(services) {
		return unknownFact("service_exposure_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	remaining -= len(services) * exposureCandidates
	selectorInventoryIncomplete := false
	for i, service := range services {
		serviceType, _, _ := unstructured.NestedString(service.GetObject(), "spec", "type")
		if serviceType == string(corev1.ServiceTypeExternalName) {
			continue
		}
		exposed := r.evaluateExposure(map[string]any{"service": resourceValue(service)})
		if exposed.Value == Unknown {
			exposureUnknown = true
			continue
		}
		if exposed.Value != True {
			continue
		}
		quota := fairCatalogQuota(remaining, len(services)-i)
		serviceRemaining := quota
		selector, found, complete := nestedStringMapNoCopyBounded(service.GetObject(), &serviceRemaining, "spec", "selector")
		if !complete {
			remaining -= quota
			selectorInventoryIncomplete = true
			continue
		}
		if !found || len(selector) == 0 {
			remaining -= quota - serviceRemaining
			continue
		}
		serviceComplete := true
		for _, pod := range podsByNamespace[service.GetNamespace()] {
			if !consumeCatalogNodes(&serviceRemaining, 1) {
				serviceComplete = false
				break
			}
			labels, _, complete := nestedStringMapNoCopyBounded(pod.GetObject(), &serviceRemaining, "metadata", "labels")
			if !complete {
				serviceComplete = false
				break
			}
			if labelsContain(labels, selector) {
				return trueFact("exposed_service_has_selected_backend", []any{catalogEvidence(service), catalogEvidence(pod)})
			}
		}
		if !serviceComplete {
			remaining -= quota
			selectorInventoryIncomplete = true
			continue
		}
		remaining -= quota - serviceRemaining
	}
	if exposureUnknown {
		return unknownFact("service_exposure_incomplete", map[string]any{})
	}
	if selectorInventoryIncomplete {
		return unknownFact("service_selector_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if !r.podInventoryComplete {
		return unknownFact("pod_inventory_completeness_unverified", map[string]any{})
	}
	return falseFact("exposed_service_backend_not_found")
}

func (r *KubescapeRuntime) evaluateAPIServiceBackend(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("apiregistration.serviceBackend", apiServiceRequirement, serviceRequirement); result != nil {
		return *result
	}
	remaining := maxAttackScenarioCatalogNodes
	serviceResources, complete := r.catalogResourcesBounded("Service", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	apiServices, complete := r.catalogResourcesBounded("APIService", "apiregistration.k8s.io", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	services := make(map[string]workloadinterface.IMetadata, len(serviceResources))
	for _, service := range serviceResources {
		services[service.GetNamespace()+"/"+service.GetName()] = service
	}
	backendUnknown := false
	for _, apiService := range apiServices {
		namespace, namespaceFound, namespaceErr := unstructured.NestedString(apiService.GetObject(), "spec", "service", "namespace")
		name, nameFound, nameErr := unstructured.NestedString(apiService.GetObject(), "spec", "service", "name")
		if namespaceErr != nil || nameErr != nil || !namespaceFound || !nameFound || namespace == "" || name == "" {
			continue
		}
		if service := services[namespace+"/"+name]; service != nil {
			matches, conclusive := apiServiceBackendPortMatches(apiService.GetObject(), service.GetObject())
			if !conclusive {
				backendUnknown = true
				continue
			}
			if matches {
				return trueFact("aggregated_api_service_backend_resolved", []any{catalogEvidence(apiService), catalogEvidence(service)})
			}
		}
	}
	if backendUnknown {
		return unknownFact("aggregated_api_service_backend_port_unverified", map[string]any{})
	}
	return falseFact("aggregated_api_service_backend_not_found")
}

func apiServiceBackendPortMatches(apiService, service map[string]any) (bool, bool) {
	port := int64(443)
	if rawPort, found, err := unstructured.NestedFieldNoCopy(apiService, "spec", "service", "port"); err != nil {
		return false, false
	} else if found {
		value, ok := integralValue(rawPort)
		if !ok || value <= 0 || value > 65535 {
			return false, false
		}
		port = value
	}
	rawPorts, found, err := unstructured.NestedFieldNoCopy(service, "spec", "ports")
	if err != nil || !found {
		return false, err == nil
	}
	ports, ok := rawPorts.([]any)
	if !ok {
		return false, false
	}
	for _, raw := range ports {
		row, ok := raw.(map[string]any)
		if !ok {
			return false, false
		}
		value, ok := integralValue(row["port"])
		if !ok {
			return false, false
		}
		if value == port {
			return true, true
		}
	}
	return false, true
}

func integralValue(value any) (int64, bool) {
	switch value := value.(type) {
	case int:
		return int64(value), true
	case int32:
		return int64(value), true
	case int64:
		return value, true
	case float64:
		converted := int64(value)
		return converted, float64(converted) == value
	default:
		return 0, false
	}
}

func (r *KubescapeRuntime) evaluateCrossNamespaceReference(_ map[string]any) FactResult {
	if result := r.requireCatalogScope(); result != nil {
		return *result
	}
	var grants []workloadinterface.IMetadata
	grantsByNamespace := make(map[string][]workloadinterface.IMetadata)
	grantInventoryReady := false
	remaining := maxAttackScenarioCatalogNodes
	grantInventoryIncomplete := false
	referenceInventoryIncomplete := false
	targetInventoryIncompleteReason := ""
	var targetInventoryIncompleteDetails map[string]any
	resources, complete := r.sortedResourcesBounded(&remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	var targetIndex map[referenceTargetKey]struct{}
	targetIndexReady := false
	targetIndexRemaining := maxAttackScenarioCatalogNodes
	grantInventoryRemaining := maxAttackScenarioCatalogNodes
	for i, resource := range resources {
		if resource.GetNamespace() == "" || !catalogCustomOrGateway(resource) {
			continue
		}
		quota := fairCatalogQuota(remaining, len(resources)-i)
		resourceRemaining := quota
		rawSpec, found, err := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec")
		if err != nil || !found {
			continue
		}
		spec, ok := rawSpec.(map[string]any)
		if !ok {
			continue
		}
		references, complete := crossNamespaceReferencesForSource(
			spec, resource.GetNamespace(), &resourceRemaining, isAPIGroup(resource, "gateway.networking.k8s.io"),
		)
		if !complete {
			remaining -= quota
			referenceInventoryIncomplete = true
			continue
		}
		resourceComplete := true
		for _, reference := range references {
			requirement, supported := referenceTargetRequirement(reference)
			if !supported {
				if targetInventoryIncompleteReason == "" {
					targetInventoryIncompleteReason = "reference_target_inventory_unsupported"
					targetInventoryIncompleteDetails = map[string]any{
						"targetGroup": reference.group, "targetKind": reference.kind,
					}
				}
				continue
			}
			if state := r.require("reference.target", requirement); state.Status != ProviderReady {
				if targetInventoryIncompleteReason == "" {
					targetInventoryIncompleteReason = state.Reason
					targetInventoryIncompleteDetails = map[string]any{
						"targetGroup": reference.group, "targetKind": reference.kind,
					}
				}
				continue
			}
			if !targetIndexReady {
				targetIndex, complete = referenceTargetIndexBounded(resources, &targetIndexRemaining)
				if !complete {
					return unknownFact("reference_target_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
				}
				targetIndexReady = true
			}
			targetExists := referenceTargetExists(targetIndex, reference)
			if !targetExists {
				continue
			}
			if !grantInventoryReady {
				if readiness := r.require("reference.crossNamespaceWithoutGrant", referenceGrantRequirement); readiness.Status != ProviderReady {
					return unknownFact(readiness.Reason, map[string]any{"fact": "reference.crossNamespaceWithoutGrant"})
				}
				grants, complete = filterSortedResourcesBounded(resources, &grantInventoryRemaining, func(resource workloadinterface.IMetadata) bool {
					return resource.GetKind() == "ReferenceGrant" && isAPIGroup(resource, "gateway.networking.k8s.io")
				})
				if !complete {
					return unknownFact("reference_grant_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
				}
				for _, grant := range grants {
					grantsByNamespace[grant.GetNamespace()] = append(grantsByNamespace[grant.GetNamespace()], grant)
				}
				grantInventoryReady = true
			}
			granted, complete := referenceGranted(grantsByNamespace[reference.namespace], resource, reference, &resourceRemaining)
			if !complete {
				grantInventoryIncomplete = true
				resourceComplete = false
				continue
			}
			if !granted {
				evidence := catalogEvidence(resource)
				evidence["targetNamespace"] = reference.namespace
				if reference.kind != "" {
					evidence["targetKind"] = reference.kind
				}
				return trueFact("cross_namespace_reference_has_no_grant", []any{evidence})
			}
		}
		if !resourceComplete {
			remaining -= quota
			continue
		}
		remaining -= quota - resourceRemaining
	}
	if targetInventoryIncompleteReason != "" {
		return unknownFact(targetInventoryIncompleteReason, targetInventoryIncompleteDetails)
	}
	if grantInventoryIncomplete {
		return unknownFact("reference_grant_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if referenceInventoryIncomplete {
		return unknownFact("reference_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if complete, reason := r.referenceSourceCoverageComplete(resources); !complete {
		return unknownFact(reason, map[string]any{"fact": "reference.crossNamespaceWithoutGrant"})
	}
	return falseFact("cross_namespace_reference_without_grant_not_found")
}

func (r *KubescapeRuntime) referenceSourceCoverageComplete(resources []workloadinterface.IMetadata) (bool, string) {
	if complete, reason := r.collectionComplete(crdRequirement); !complete {
		return false, reason
	}
	requirements := make(map[gvrRequirement]struct{})
	for _, resource := range resources {
		if resource.GetKind() != "CustomResourceDefinition" || !isAPIGroup(resource, "apiextensions.k8s.io") {
			continue
		}
		scope, scopeFound, scopeErr := unstructured.NestedString(resource.GetObject(), "spec", "scope")
		group, groupFound, groupErr := unstructured.NestedString(resource.GetObject(), "spec", "group")
		plural, pluralFound, pluralErr := unstructured.NestedString(resource.GetObject(), "spec", "names", "plural")
		if scopeErr != nil || groupErr != nil || pluralErr != nil || !scopeFound || !groupFound || !pluralFound || group == "" || plural == "" {
			return false, "reference_source_inventory_invalid"
		}
		if scope == "Namespaced" {
			requirements[gvrRequirement{group: group, resource: plural}] = struct{}{}
		}
	}
	ordered := make([]gvrRequirement, 0, len(requirements))
	for requirement := range requirements {
		ordered = append(ordered, requirement)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].group != ordered[j].group {
			return ordered[i].group < ordered[j].group
		}
		return ordered[i].resource < ordered[j].resource
	})
	for _, requirement := range ordered {
		if complete, reason := r.collectionComplete(requirement); !complete {
			return false, reason
		}
	}
	return true, ""
}

func referenceTargetRequirement(reference crossNamespaceReference) (gvrRequirement, bool) {
	var requirement gvrRequirement
	switch {
	case reference.group == "" && reference.kind == "Service":
		requirement = serviceRequirement
	case reference.group == "" && reference.kind == "Secret":
		requirement = secretRequirement
	case reference.group == "" && reference.kind == "ConfigMap":
		requirement = configMapRequirement
	case reference.group == "gateway.networking.k8s.io" && reference.kind == "Gateway":
		requirement = gatewayRequirement
	default:
		return gvrRequirement{}, false
	}
	return requirement, true
}

func (r *KubescapeRuntime) evaluateGeneratedIdentity(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("controller.generatedIdentity", append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...); result != nil {
		return *result
	}
	if !r.providerReady("rbac.directlyAllows") {
		state := r.readiness["rbac.directlyAllows"]
		return unknownFact(state.Reason, map[string]any{"fact": "rbac.directlyAllows"})
	}
	remaining := maxAttackScenarioCatalogNodes
	serviceAccounts, complete := r.catalogResourcesBounded("ServiceAccount", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	inventoryIncomplete := false
	nameLimited := false
	for i, serviceAccount := range serviceAccounts {
		quota := fairCatalogQuota(remaining, len(serviceAccounts)-i)
		serviceAccountRemaining := quota
		owners, found, complete := nestedSliceNoCopyBounded(serviceAccount.GetObject(), &serviceAccountRemaining, "metadata", "ownerReferences")
		if !complete {
			remaining -= quota
			inventoryIncomplete = true
			continue
		}
		if !found || !hasCustomControllerOwner(owners) {
			remaining -= quota - serviceAccountRemaining
			continue
		}
		subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: serviceAccount.GetNamespace(), Name: serviceAccount.GetName()}
		rules, used, complete := catalogDirectRulesBounded(r.rbac, subject, serviceAccountRemaining)
		if !complete {
			remaining -= quota
			inventoryIncomplete = true
			continue
		}
		serviceAccountRemaining -= used
		for _, rule := range rules {
			base, name := policyRuleAllows(rule.Rule.Verbs, rule.Rule.APIGroups, rule.Rule.Resources, rule.Rule.ResourceNames, "get", "", "secrets", "")
			if base && (name || len(rule.Rule.ResourceNames) > 0) {
				return trueFact("controller_owned_identity_reads_secrets", []any{catalogEvidence(serviceAccount)})
			}
			if base {
				nameLimited = true
			}
		}
		remaining -= quota - serviceAccountRemaining
	}
	if inventoryIncomplete {
		return unknownFact("controller_identity_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if nameLimited {
		return unknownFact("rbac_resource_name_required", map[string]any{"fact": "controller.generatedIdentity"})
	}
	return falseFact("controller_generated_privileged_identity_not_found")
}

func (r *KubescapeRuntime) evaluateLocalResourceReference(_ map[string]any) FactResult {
	if result := r.requireCatalogScope(); result != nil {
		return *result
	}
	remaining := maxAttackScenarioCatalogNodes
	inventoryIncomplete := false
	resources, complete := r.sortedResourcesBounded(&remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	for i, resource := range resources {
		if !catalogCustomOrGateway(resource) {
			continue
		}
		quota := fairCatalogQuota(remaining, len(resources)-i)
		resourceRemaining := quota
		spec, found, err := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec")
		if err != nil || !found {
			continue
		}
		path, risky, complete := localReferencePath(spec, "spec", &resourceRemaining)
		if !complete {
			remaining -= quota
			inventoryIncomplete = true
			continue
		}
		if risky {
			evidence := catalogEvidence(resource)
			evidence["field"] = path
			return trueFact("controller_input_contains_local_resource_reference", []any{evidence})
		}
		remaining -= quota - resourceRemaining
	}
	if inventoryIncomplete {
		return unknownFact("local_reference_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if complete, reason := r.referenceSourceCoverageComplete(resources); !complete {
		return unknownFact(reason, map[string]any{"fact": "reference.localResource"})
	}
	return falseFact("controller_local_resource_reference_not_found")
}

func (r *KubescapeRuntime) catalogResourcesBounded(kind, group string, remaining *int) ([]workloadinterface.IMetadata, bool) {
	return r.filteredResourcesBounded(remaining, func(resource workloadinterface.IMetadata) bool {
		return resource.GetKind() == kind && isAPIGroup(resource, group)
	})
}

func (r *KubescapeRuntime) catalogResourcesByKindGroupsBounded(wanted map[string]string, remaining *int) ([]workloadinterface.IMetadata, bool) {
	return r.filteredResourcesBounded(remaining, func(resource workloadinterface.IMetadata) bool {
		group, ok := wanted[resource.GetKind()]
		return ok && isAPIGroup(resource, group)
	})
}

func (r *KubescapeRuntime) sortedResourcesBounded(remaining *int) ([]workloadinterface.IMetadata, bool) {
	return r.filteredResourcesBounded(remaining, func(workloadinterface.IMetadata) bool { return true })
}

func (r *KubescapeRuntime) filteredResourcesBounded(remaining *int, include func(workloadinterface.IMetadata) bool) ([]workloadinterface.IMetadata, bool) {
	if remaining == nil || *remaining < 0 {
		return nil, false
	}
	count := 0
	for _, resource := range r.resources {
		if resource != nil && include(resource) {
			count++
			if count > *remaining {
				return nil, false
			}
		}
	}
	resources := make([]workloadinterface.IMetadata, 0, count)
	for _, resource := range r.resources {
		if resource != nil && include(resource) {
			resources = append(resources, resource)
		}
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].GetID() < resources[j].GetID() })
	*remaining -= count
	return resources, true
}

func filterSortedResourcesBounded(resources []workloadinterface.IMetadata, remaining *int, include func(workloadinterface.IMetadata) bool) ([]workloadinterface.IMetadata, bool) {
	if remaining == nil || *remaining < 0 {
		return nil, false
	}
	count := 0
	for _, resource := range resources {
		if resource != nil && include(resource) {
			count++
			if count > *remaining {
				return nil, false
			}
		}
	}
	filtered := make([]workloadinterface.IMetadata, 0, count)
	for _, resource := range resources {
		if resource != nil && include(resource) {
			filtered = append(filtered, resource)
		}
	}
	*remaining -= count
	return filtered, true
}

type referenceTargetKey struct {
	group, kind, namespace, name string
}

func referenceTargetIndexBounded(resources []workloadinterface.IMetadata, remaining *int) (map[referenceTargetKey]struct{}, bool) {
	if remaining == nil || *remaining < 0 {
		return nil, false
	}
	count := 0
	for _, resource := range resources {
		if resource != nil && isSupportedReferenceTarget(resource) {
			count++
			if count > *remaining {
				return nil, false
			}
		}
	}
	index := make(map[referenceTargetKey]struct{}, count)
	for _, target := range resources {
		if target == nil {
			continue
		}
		group, supported := referenceTargetResourceGroup(target)
		if supported {
			index[referenceTargetKey{group: group, kind: target.GetKind(), namespace: target.GetNamespace(), name: target.GetName()}] = struct{}{}
		}
	}
	*remaining -= count
	return index, true
}

func isSupportedReferenceTarget(resource workloadinterface.IMetadata) bool {
	_, supported := referenceTargetResourceGroup(resource)
	return supported
}

func referenceTargetExists(index map[referenceTargetKey]struct{}, reference crossNamespaceReference) bool {
	_, exists := index[referenceTargetKey{group: reference.group, kind: reference.kind, namespace: reference.namespace, name: reference.name}]
	return exists
}

func referenceTargetResourceGroup(resource workloadinterface.IMetadata) (string, bool) {
	if resource == nil {
		return "", false
	}
	apiVersion, ok := resource.GetObject()["apiVersion"].(string)
	if !ok {
		return "", false
	}
	groupVersion, err := schema.ParseGroupVersion(apiVersion)
	if err != nil || groupVersion.Version == "" {
		return "", false
	}
	_, supported := referenceTargetRequirement(crossNamespaceReference{group: groupVersion.Group, kind: resource.GetKind()})
	return groupVersion.Group, supported
}

func catalogEvidence(resource workloadinterface.IMetadata) map[string]any {
	return map[string]any{"kind": resource.GetKind(), "namespace": resource.GetNamespace(), "name": resource.GetName(), "id": resource.GetID()}
}

func fairCatalogQuota(remaining, targets int) int {
	if remaining <= 0 || targets <= 0 {
		return 0
	}
	return remaining / targets
}

func catalogDirectRulesBounded(index *rbacgraph.Index, subject rbacgraph.Subject, maxWork int) ([]rbacgraph.ScopedRule, int, bool) {
	if maxWork < 0 {
		return nil, 0, false
	}
	rules, truncated, used := index.DirectRulesBoundedWithWork(subject, maxWork)
	if truncated {
		return nil, maxWork, false
	}
	if used > maxWork {
		return nil, maxWork, false
	}
	for _, scoped := range rules {
		cost := len(scoped.Rule.Verbs) + len(scoped.Rule.APIGroups) + len(scoped.Rule.Resources) + len(scoped.Rule.ResourceNames)
		if cost > maxWork-used {
			return nil, maxWork, false
		}
		used += cost
	}
	return rules, used, true
}

func nestedSliceNoCopyBounded(object map[string]any, remaining *int, fields ...string) ([]any, bool, bool) {
	value, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil || !found {
		return nil, false, true
	}
	values, ok := value.([]any)
	if !ok {
		return nil, false, true
	}
	if !consumeCatalogNodes(remaining, len(values)) {
		return nil, true, false
	}
	return values, true, true
}

func nestedStringMapNoCopyBounded(object map[string]any, remaining *int, fields ...string) (map[string]string, bool, bool) {
	value, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil || !found {
		return nil, false, true
	}
	switch values := value.(type) {
	case map[string]string:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, true, false
		}
		return values, true, true
	case map[string]any:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, true, false
		}
		out := make(map[string]string, len(values))
		for key, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil, false, true
			}
			out[key] = text
		}
		return out, true, true
	default:
		return nil, false, true
	}
}

func stringValuesBounded(value any, remaining *int) ([]string, bool) {
	switch values := value.(type) {
	case []string:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, false
		}
		return values, true
	case []any:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, false
		}
		out := make([]string, 0, len(values))
		for _, value := range values {
			if text, ok := value.(string); ok {
				out = append(out, text)
			}
		}
		return out, true
	default:
		return nil, true
	}
}

func admissionMatchConditionsApply(object map[string]any, remaining *int, fields ...string) (bool, bool, bool) {
	raw, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil {
		return false, false, true
	}
	if !found {
		return true, true, true
	}
	conditions, ok := raw.([]any)
	if !ok {
		return false, false, true
	}
	if !consumeCatalogNodes(remaining, len(conditions)) {
		return false, false, false
	}
	unresolved := false
	for _, rawCondition := range conditions {
		condition, ok := rawCondition.(map[string]any)
		if !ok {
			unresolved = true
			continue
		}
		expression, ok := condition["expression"].(string)
		if !ok {
			unresolved = true
			continue
		}
		switch strings.TrimSpace(expression) {
		case "false":
			return false, true, true
		case "true":
		default:
			unresolved = true
		}
	}
	if unresolved {
		return false, false, true
	}
	return true, true, true
}

type admissionSelectorConstraints struct {
	namespaceDisjoint bool
	objectDisjoint    bool
}

func admissionSelectorConstraintsForPair(policy, binding map[string]any, remaining *int) (admissionSelectorConstraints, bool, bool) {
	constraints := admissionSelectorConstraints{}
	for _, field := range []string{"namespaceSelector", "objectSelector"} {
		left, leftFound, leftConclusive, complete := admissionSelectorMatchLabels(policy, remaining, "spec", "matchConstraints", field)
		if !complete {
			return admissionSelectorConstraints{}, false, false
		}
		right, rightFound, rightConclusive, complete := admissionSelectorMatchLabels(binding, remaining, "spec", "matchResources", field)
		if !complete {
			return admissionSelectorConstraints{}, false, false
		}
		if !leftConclusive || !rightConclusive {
			return admissionSelectorConstraints{}, false, true
		}
		if !leftFound || !rightFound {
			continue
		}
		for key, leftValue := range left {
			if rightValue, ok := right[key]; ok && rightValue != leftValue {
				if field == "namespaceSelector" {
					constraints.namespaceDisjoint = true
				} else {
					constraints.objectDisjoint = true
				}
				break
			}
		}
	}
	return constraints, true, true
}

func admissionSelectorMatchLabels(object map[string]any, remaining *int, fields ...string) (map[string]string, bool, bool, bool) {
	raw, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil {
		return nil, false, false, true
	}
	if !found || raw == nil {
		return nil, false, true, true
	}
	selector, ok := raw.(map[string]any)
	if !ok {
		return nil, true, false, true
	}
	if !consumeCatalogNodes(remaining, len(selector)) {
		return nil, true, false, false
	}
	if expressions, present := selector["matchExpressions"]; present {
		values, ok := expressions.([]any)
		if !ok {
			return nil, true, false, true
		}
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, true, false, false
		}
		if len(values) > 0 {
			return nil, true, false, true
		}
	}
	rawLabels, present := selector["matchLabels"]
	if !present {
		return map[string]string{}, true, true, true
	}
	labels, ok := rawLabels.(map[string]any)
	if !ok {
		return nil, true, false, true
	}
	if !consumeCatalogNodes(remaining, len(labels)) {
		return nil, true, false, false
	}
	out := make(map[string]string, len(labels))
	for key, rawValue := range labels {
		value, ok := rawValue.(string)
		if !ok {
			return nil, true, false, true
		}
		out[key] = value
	}
	return out, true, true, true
}

func (r *KubescapeRuntime) admissionParametersAvailable(policy, binding workloadinterface.IMetadata) (bool, bool) {
	rawKind, found, err := unstructured.NestedFieldNoCopy(policy.GetObject(), "spec", "paramKind")
	if err != nil {
		return false, false
	}
	if !found {
		return true, true
	}
	paramKind, ok := rawKind.(map[string]any)
	if !ok {
		return false, false
	}
	apiVersion, apiOK := paramKind["apiVersion"].(string)
	kind, kindOK := paramKind["kind"].(string)
	groupVersion, parseErr := schema.ParseGroupVersion(apiVersion)
	if !apiOK || !kindOK || kind == "" || parseErr != nil {
		return false, false
	}
	rawRef, found, err := unstructured.NestedFieldNoCopy(binding.GetObject(), "spec", "paramRef")
	if err != nil || !found {
		return false, false
	}
	paramRef, ok := rawRef.(map[string]any)
	if !ok {
		return false, false
	}
	name, nameOK := paramRef["name"].(string)
	if !nameOK || name == "" {
		return false, false
	}
	namespace, _ := paramRef["namespace"].(string)
	for _, resource := range r.resources {
		if resource != nil && resource.GetKind() == kind && resource.GetName() == name &&
			(namespace == "" || resource.GetNamespace() == namespace) && isAPIGroup(resource, groupVersion.Group) {
			return true, true
		}
	}
	return false, false
}

func admissionRuleTargetsWorkload(operations, groups, resources []string) bool {
	operationMatches := false
	for _, operation := range operations {
		switch strings.ToUpper(operation) {
		case "*", "CREATE", "UPDATE":
			operationMatches = true
		}
	}
	if !operationMatches {
		return false
	}
	for _, group := range groups {
		for _, resource := range resources {
			if admissionResourceTargetsWorkload(group, resource) {
				return true
			}
		}
	}
	return false
}

type admissionWorkloadRule struct {
	operations []string
	groups     []string
	versions   []string
	resources  []string
	names      []string
	exclusions []admissionWorkloadRule
}

var admissionWorkloadResources = map[string][]string{
	"":           {"pods", "replicationcontrollers"},
	"apps":       {"deployments", "replicasets", "statefulsets", "daemonsets"},
	"extensions": {"deployments", "replicasets", "statefulsets", "daemonsets"},
	"batch":      {"jobs", "cronjobs"},
}

func admissionWorkloadRulesOverlap(left, right []admissionWorkloadRule, remaining *int) (bool, bool) {
	return admissionWorkloadRulesOverlapWithSelectors(left, right, admissionSelectorConstraints{}, remaining)
}

func admissionWorkloadRulesOverlapWithSelectors(left, right []admissionWorkloadRule, selectors admissionSelectorConstraints, remaining *int) (bool, bool) {
	if selectors.namespaceDisjoint {
		return false, true
	}
	for _, a := range left {
		for _, b := range right {
			if !consumeCatalogNodes(remaining, 1+len(a.versions)+len(b.versions)) {
				return false, false
			}
			versions := admissionVersionIntersection(a.versions, b.versions)
			if len(versions) == 0 {
				continue
			}
			for _, operation := range []string{"CREATE", "UPDATE"} {
				// Admission object selectors are tested against either oldObject or
				// the new object. Conflicting selectors therefore remain compatible
				// for an UPDATE that transitions between the two label sets, but not
				// for CREATE, which has only the new object.
				if selectors.objectDisjoint && operation != "UPDATE" {
					continue
				}
				if !admissionValueMatches(a.operations, operation) || !admissionValueMatches(b.operations, operation) {
					continue
				}
				for group, resources := range admissionWorkloadResources {
					for _, resource := range resources {
						for _, version := range versions {
							if !consumeCatalogNodes(remaining, 1) {
								return false, false
							}
							if admissionRuleMatchesRequest(a, operation, group, version, resource) &&
								admissionRuleMatchesRequest(b, operation, group, version, resource) {
								nameExists, complete := admissionRequestNameExists(a, b, operation, group, version, resource, remaining)
								if !complete {
									return false, false
								}
								if nameExists {
									return true, true
								}
							}
						}
					}
				}
			}
		}
	}
	return false, true
}

func admissionRequestNameExists(a, b admissionWorkloadRule, operation, group, version, resource string, remaining *int) (bool, bool) {
	if len(a.names) == 0 && len(b.names) == 0 {
		leftExcludesAll, complete := admissionRequestNameExcluded(a.exclusions, operation, group, version, resource, "", remaining)
		if !complete {
			return false, false
		}
		rightExcludesAll, complete := admissionRequestNameExcluded(b.exclusions, operation, group, version, resource, "", remaining)
		if !complete {
			return false, false
		}
		// Finite named exclusions cannot exhaust the unbounded object-name domain.
		return !leftExcludesAll && !rightExcludesAll, true
	}
	candidates, other := a.names, b.names
	if len(candidates) == 0 || (len(other) > 0 && len(other) < len(candidates)) {
		candidates, other = other, candidates
	}
	for _, name := range candidates {
		if !consumeCatalogNodes(remaining, 1) {
			return false, false
		}
		if len(other) > 0 {
			if !consumeCatalogNodes(remaining, len(other)) {
				return false, false
			}
			if !slices.Contains(other, name) {
				continue
			}
		}
		leftExcluded, complete := admissionRequestNameExcluded(a.exclusions, operation, group, version, resource, name, remaining)
		if !complete {
			return false, false
		}
		rightExcluded, complete := admissionRequestNameExcluded(b.exclusions, operation, group, version, resource, name, remaining)
		if !complete {
			return false, false
		}
		if !leftExcluded && !rightExcluded {
			return true, true
		}
	}
	return false, true
}

func admissionVersionIntersection(left, right []string) []string {
	leftWildcard := slices.Contains(left, "*")
	rightWildcard := slices.Contains(right, "*")
	if leftWildcard && rightWildcard {
		return []string{"v1"}
	}
	seen := map[string]bool{}
	for _, version := range left {
		if version != "*" && (rightWildcard || slices.Contains(right, version)) {
			seen[version] = true
		}
	}
	if leftWildcard {
		for _, version := range right {
			if version != "*" {
				seen[version] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func admissionRuleMatchesRequest(rule admissionWorkloadRule, operation, group, version, resource string) bool {
	return admissionValueMatches(rule.operations, operation) &&
		admissionValueMatches(rule.groups, group) &&
		admissionValueMatches(rule.versions, version) &&
		admissionResourceValueMatches(rule.resources, resource)
}

func admissionRequestNameExcluded(exclusions []admissionWorkloadRule, operation, group, version, resource, name string, remaining *int) (bool, bool) {
	for _, exclusion := range exclusions {
		if !consumeCatalogNodes(remaining, 1) {
			return false, false
		}
		if !admissionRuleMatchesRequest(exclusion, operation, group, version, resource) {
			continue
		}
		if len(exclusion.names) == 0 {
			return true, true
		}
		if name != "" {
			if !consumeCatalogNodes(remaining, len(exclusion.names)) {
				return false, false
			}
			if slices.Contains(exclusion.names, name) {
				return true, true
			}
		}
	}
	return false, true
}

func admissionValueMatches(values []string, candidate string) bool {
	return slices.Contains(values, "*") || slices.Contains(values, candidate)
}

func admissionResourceValueMatches(values []string, candidate string) bool {
	for _, value := range values {
		if value == "*" || value == "*/*" || value == candidate {
			return true
		}
	}
	return false
}

func admissionResourceTargetsWorkload(group, resource string) bool {
	if resource == "*" || resource == "*/*" {
		switch group {
		case "*", "", "apps", "batch", "extensions":
			return true
		default:
			return false
		}
	}
	if group == "*" {
		return slices.Contains([]string{"pods", "replicationcontrollers", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs"}, resource)
	}
	switch group {
	case "":
		return resource == "pods" || resource == "replicationcontrollers"
	case "apps", "extensions":
		return slices.Contains([]string{"deployments", "replicasets", "statefulsets", "daemonsets"}, resource)
	case "batch":
		return resource == "jobs" || resource == "cronjobs"
	default:
		return false
	}
}

func admissionStringList(rule map[string]any, field string, remaining *int) ([]string, bool, bool) {
	raw, present := rule[field]
	if !present {
		return nil, true, false
	}
	var values []string
	switch typed := raw.(type) {
	case []string:
		if !consumeCatalogNodes(remaining, len(typed)) {
			return nil, false, false
		}
		values = typed
	case []any:
		if !consumeCatalogNodes(remaining, len(typed)) {
			return nil, false, false
		}
		values = make([]string, 0, len(typed))
		for _, value := range typed {
			text, ok := value.(string)
			if !ok {
				return nil, true, false
			}
			values = append(values, text)
		}
	default:
		return nil, true, false
	}
	return values, true, true
}

func admissionOptionalStringList(rule map[string]any, field string, remaining *int) ([]string, bool, bool) {
	if _, present := rule[field]; !present {
		return nil, true, true
	}
	return admissionStringList(rule, field, remaining)
}

func admissionResourceRulesWorkloadConstraints(object map[string]any, remaining *int, missingMatchesAll bool, fields ...string) ([]admissionWorkloadRule, bool, bool) {
	raw, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil {
		return nil, false, true
	}
	var matched []admissionWorkloadRule
	conclusive := true
	if !found {
		if missingMatchesAll {
			matched = []admissionWorkloadRule{{operations: []string{"*"}, groups: []string{"*"}, versions: []string{"*"}, resources: []string{"*"}}}
		} else {
			return nil, false, true
		}
	} else {
		rules, ok := raw.([]any)
		if !ok || len(rules) == 0 {
			return nil, false, true
		}
		if !consumeCatalogNodes(remaining, len(rules)) {
			return nil, false, false
		}
		for _, rawRule := range rules {
			rule, ok := rawRule.(map[string]any)
			if !ok {
				conclusive = false
				continue
			}
			operations, complete, valid := admissionStringList(rule, "operations", remaining)
			if !complete {
				return nil, false, false
			}
			groups, complete, groupsValid := admissionStringList(rule, "apiGroups", remaining)
			if !complete {
				return nil, false, false
			}
			resources, complete, resourcesValid := admissionStringList(rule, "resources", remaining)
			if !complete {
				return nil, false, false
			}
			versions, complete, versionsValid := admissionStringList(rule, "apiVersions", remaining)
			if !complete {
				return nil, false, false
			}
			if _, present := rule["apiVersions"]; !present {
				versions, versionsValid = []string{"*"}, true
			}
			names, complete, namesValid := admissionOptionalStringList(rule, "resourceNames", remaining)
			if !complete {
				return nil, false, false
			}
			if !valid || !groupsValid || !resourcesValid || !versionsValid || !namesValid {
				conclusive = false
				continue
			}
			if scope, present := rule["scope"]; present {
				text, ok := scope.(string)
				if !ok {
					conclusive = false
					continue
				}
				if text == "Cluster" {
					continue
				}
				if text != "" && text != "*" && text != "Namespaced" {
					conclusive = false
					continue
				}
			}
			if admissionRuleTargetsWorkload(operations, groups, resources) {
				matched = append(matched, admissionWorkloadRule{operations: operations, groups: groups, versions: versions, resources: resources, names: names})
			}
		}
	}
	if len(matched) == 0 {
		return nil, conclusive, true
	}
	excludeFields := append([]string(nil), fields...)
	excludeFields[len(excludeFields)-1] = "excludeResourceRules"
	rawExcluded, excludedFound, excludedErr := unstructured.NestedFieldNoCopy(object, excludeFields...)
	if excludedErr != nil {
		return nil, false, true
	}
	if !excludedFound {
		return matched, conclusive, true
	}
	excluded, ok := rawExcluded.([]any)
	if !ok {
		return nil, false, true
	}
	if !consumeCatalogNodes(remaining, len(excluded)) {
		return nil, false, false
	}
	var exclusions []admissionWorkloadRule
	for _, rawRule := range excluded {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			return nil, false, true
		}
		operations, complete, valid := admissionStringList(rule, "operations", remaining)
		if !complete {
			return nil, false, false
		}
		groups, complete, groupsValid := admissionStringList(rule, "apiGroups", remaining)
		if !complete {
			return nil, false, false
		}
		resources, complete, resourcesValid := admissionStringList(rule, "resources", remaining)
		if !complete {
			return nil, false, false
		}
		versions, complete, versionsValid := admissionStringList(rule, "apiVersions", remaining)
		if !complete {
			return nil, false, false
		}
		if _, present := rule["apiVersions"]; !present {
			versions, versionsValid = []string{"*"}, true
		}
		names, complete, namesValid := admissionOptionalStringList(rule, "resourceNames", remaining)
		if !complete {
			return nil, false, false
		}
		if !valid || !groupsValid || !resourcesValid || !versionsValid || !namesValid {
			return matched, false, true
		}
		if scope, present := rule["scope"]; present {
			text, ok := scope.(string)
			if !ok {
				return matched, false, true
			}
			if text == "Cluster" {
				continue
			}
			if text != "" && text != "*" && text != "Namespaced" {
				return matched, false, true
			}
		}
		if admissionRuleTargetsWorkload(operations, groups, resources) {
			exclusions = append(exclusions, admissionWorkloadRule{operations: operations, groups: groups, versions: versions, resources: resources, names: names})
		}
	}
	for i := range matched {
		matched[i].exclusions = exclusions
	}
	return matched, conclusive, true
}

func workloadPodSpec(resource workloadinterface.IMetadata) (*corev1.PodSpec, bool) {
	workload, ok := resource.(workloadinterface.IBasicWorkload)
	if !ok {
		return nil, false
	}
	spec, err := workload.GetPodSpec()
	return spec, err == nil && spec != nil
}

func (r *KubescapeRuntime) templateServiceAccountReadsSecrets(namespace string, spec *corev1.PodSpec, maxWork int) (bool, int, bool) {
	name := spec.ServiceAccountName
	if name == "" {
		name = "default"
	}
	if !r.rbac.HasServiceAccount(namespace, name) {
		return false, 0, true
	}
	subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: namespace, Name: name}
	rules, used, complete := catalogDirectRulesBounded(r.rbac, subject, maxWork)
	if !complete {
		return false, maxWork, false
	}
	for _, rule := range rules {
		base, nameMatch := policyRuleAllows(rule.Rule.Verbs, rule.Rule.APIGroups, rule.Rule.Resources, rule.Rule.ResourceNames, "get", "", "secrets", "")
		if base && (nameMatch || len(rule.Rule.ResourceNames) > 0) {
			return true, used, true
		}
	}
	return false, used, true
}

func templateHasHostControl(spec *corev1.PodSpec) bool {
	if spec.HostNetwork || spec.HostPID || spec.HostIPC {
		return true
	}
	for _, containers := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for i := range containers {
			securityContext := containers[i].SecurityContext
			if securityContext != nil && securityContext.Privileged != nil && *securityContext.Privileged {
				return true
			}
		}
	}
	for i := range spec.EphemeralContainers {
		securityContext := spec.EphemeralContainers[i].SecurityContext
		if securityContext != nil && securityContext.Privileged != nil && *securityContext.Privileged {
			return true
		}
	}
	for i := range spec.Volumes {
		if spec.Volumes[i].HostPath != nil {
			return true
		}
	}
	return false
}

func templateWritesStaticManifest(spec *corev1.PodSpec) (bool, bool) {
	hostPaths := map[string]string{}
	for i := range spec.Volumes {
		volume := spec.Volumes[i]
		if volume.HostPath != nil {
			hostPaths[volume.Name] = volume.HostPath.Path
		}
	}
	if len(hostPaths) == 0 {
		return false, false
	}
	unresolved := false
	checkMount := func(mount corev1.VolumeMount) bool {
		hostPath, found := hostPaths[mount.Name]
		if !found || mount.ReadOnly {
			return false
		}
		if mount.SubPathExpr != "" {
			unresolved = unresolved || pathContainsStaticManifestDirectory(hostPath)
			return false
		}
		effective, ok := literalSubPath(hostPath, mount.SubPath)
		if !ok {
			unresolved = true
			return false
		}
		return pathContainsStaticManifestDirectory(effective)
	}
	for _, containers := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for i := range containers {
			for _, mount := range containers[i].VolumeMounts {
				if checkMount(mount) {
					return true, unresolved
				}
			}
		}
	}
	for i := range spec.EphemeralContainers {
		for _, mount := range spec.EphemeralContainers[i].VolumeMounts {
			if checkMount(mount) {
				return true, unresolved
			}
		}
	}
	return false, unresolved
}

func literalSubPath(hostPath, subPath string) (string, bool) {
	if subPath == "" {
		return path.Clean(hostPath), true
	}
	if path.IsAbs(subPath) {
		return "", false
	}
	for _, element := range strings.Split(subPath, "/") {
		if element == ".." {
			return "", false
		}
	}
	return path.Join(hostPath, subPath), true
}

func pathContainsStaticManifestDirectory(hostPath string) bool {
	clean := path.Clean(hostPath)
	const manifests = "/etc/kubernetes/manifests"
	return clean == manifests || clean == "/" || strings.HasPrefix(manifests, clean+"/") || strings.HasPrefix(clean, manifests+"/")
}

func labelsContain(labels, selector map[string]string) bool {
	for key, value := range selector {
		actual, found := labels[key]
		if !found || actual != value {
			return false
		}
	}
	return true
}

type crossNamespaceReference struct {
	namespace string
	name      string
	kind      string
	group     string
}

func crossNamespaceReferences(value any, sourceNamespace string, remaining *int) ([]crossNamespaceReference, bool) {
	return crossNamespaceReferencesForSource(value, sourceNamespace, remaining, false)
}

func crossNamespaceReferencesForSource(value any, sourceNamespace string, remaining *int, _ bool) ([]crossNamespaceReference, bool) {
	return crossNamespaceReferencesAt(value, sourceNamespace, "", remaining)
}

func crossNamespaceReferencesAt(value any, sourceNamespace, field string, remaining *int) ([]crossNamespaceReference, bool) {
	if !consumeCatalogNodes(remaining, 1) {
		return nil, false
	}
	var references []crossNamespaceReference
	switch value := value.(type) {
	case map[string]any:
		// Every entry requires at least one subsequent traversal node. Reject the
		// container before allocating and sorting its key list when it cannot fit.
		if len(value) > *remaining {
			return nil, false
		}
		if referenceField(field) {
			namespace, _ := value["namespace"].(string)
			name, _ := value["name"].(string)
			if name == "" {
				name, _ = value["secretName"].(string)
			}
			if name == "" {
				name, _ = value["serviceName"].(string)
			}
			if namespace != "" && namespace != sourceNamespace && name != "" {
				kind, _ := value["kind"].(string)
				group, _ := value["group"].(string)
				kind, group = referenceDefaults(field, kind, group)
				if kind != "" {
					references = append(references, crossNamespaceReference{namespace: namespace, name: name, kind: kind, group: group})
				}
			}
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			children, complete := crossNamespaceReferencesAt(value[key], sourceNamespace, key, remaining)
			if !complete {
				return nil, false
			}
			references = append(references, children...)
		}
	case []any:
		if len(value) > *remaining {
			return nil, false
		}
		for _, child := range value {
			children, complete := crossNamespaceReferencesAt(child, sourceNamespace, field, remaining)
			if !complete {
				return nil, false
			}
			references = append(references, children...)
		}
	}
	return references, true
}

func referenceField(field string) bool {
	field = strings.ToLower(strings.TrimSpace(field))
	return strings.HasSuffix(field, "ref") || strings.HasSuffix(field, "refs") ||
		field == "backends" || field == "parents"
}

func referenceDefaults(field, kind, group string) (string, string) {
	field = strings.ToLower(strings.TrimSpace(field))
	// Gateway parentRefs are authorized by the target Gateway listener's
	// allowedRoutes policy, not by ReferenceGrant.
	if field == "parentref" || field == "parentrefs" || field == "parents" {
		return "", group
	}
	if kind != "" {
		return kind, group
	}
	switch field {
	case "backendref", "backendrefs", "backends", "serviceref", "servicerefs":
		return "Service", group
	case "certificateref", "certificaterefs", "secretref", "secretrefs":
		return "Secret", group
	case "configmapref", "configmaprefs":
		return "ConfigMap", group
	default:
		return "", group
	}
}

func referenceGranted(grants []workloadinterface.IMetadata, source workloadinterface.IMetadata, reference crossNamespaceReference, remaining *int) (bool, bool) {
	sourceGV, err := schema.ParseGroupVersion(stringValue(source.GetObject()["apiVersion"]))
	if err != nil {
		return false, true
	}
	for _, grant := range grants {
		if grant.GetNamespace() != reference.namespace {
			continue
		}
		from, _, complete := nestedSliceNoCopyBounded(grant.GetObject(), remaining, "spec", "from")
		if !complete {
			return false, false
		}
		to, _, complete := nestedSliceNoCopyBounded(grant.GetObject(), remaining, "spec", "to")
		if !complete {
			return false, false
		}
		fromMatches := false
		for _, raw := range from {
			row, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			group, _ := row["group"].(string)
			kind, _ := row["kind"].(string)
			namespace, _ := row["namespace"].(string)
			if group == sourceGV.Group && kind == source.GetKind() && namespace == source.GetNamespace() {
				fromMatches = true
				break
			}
		}
		if !fromMatches {
			continue
		}
		for _, raw := range to {
			row, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			group, _ := row["group"].(string)
			kind, _ := row["kind"].(string)
			name, hasName := row["name"].(string)
			if group == reference.group && kind == reference.kind && (!hasName || name == "" || name == reference.name) {
				return true, true
			}
		}
	}
	return false, true
}

func hasCustomControllerOwner(owners []any) bool {
	for _, raw := range owners {
		owner, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		apiVersion, _ := owner["apiVersion"].(string)
		controller, _, _ := unstructured.NestedBool(owner, "controller")
		groupVersion, err := schema.ParseGroupVersion(apiVersion)
		if err == nil && controller && customAPIGroup(groupVersion.Group) {
			return true
		}
	}
	return false
}

func catalogCustomOrGateway(resource workloadinterface.IMetadata) bool {
	apiVersion, _ := resource.GetObject()["apiVersion"].(string)
	groupVersion, err := schema.ParseGroupVersion(apiVersion)
	return err == nil && (customAPIGroup(groupVersion.Group) || groupVersion.Group == "gateway.networking.k8s.io")
}

func customAPIGroup(group string) bool {
	switch group {
	case "", "apps", "batch", "autoscaling", "policy", "rbac.authorization.k8s.io", "admissionregistration.k8s.io",
		"apiextensions.k8s.io", "apiregistration.k8s.io", "authentication.k8s.io", "authorization.k8s.io",
		"certificates.k8s.io", "coordination.k8s.io", "discovery.k8s.io", "events.k8s.io", "networking.k8s.io",
		"node.k8s.io", "scheduling.k8s.io", "storage.k8s.io", "flowcontrol.apiserver.k8s.io":
		return false
	default:
		return group != ""
	}
}

func localReferencePath(value any, path string, remaining *int) (string, bool, bool) {
	if !consumeCatalogNodes(remaining, 1) {
		return "", false, false
	}
	switch value := value.(type) {
	case string:
		lower := strings.ToLower(strings.TrimSpace(value))
		if strings.Contains(lower, "../") || strings.Contains(lower, "..\\") || strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "/etc/") || strings.HasPrefix(lower, "/var/run/") {
			return path, true, true
		}
	case map[string]any:
		// Bound before allocating a key slice; a single wide object must not
		// bypass the advertised traversal limit through allocation or sorting.
		if len(value) > *remaining {
			return "", false, false
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			foundPath, found, complete := localReferencePath(value[key], path+"."+key, remaining)
			if !complete || found {
				return foundPath, found, complete
			}
		}
	case []any:
		if len(value) > *remaining {
			return "", false, false
		}
		for _, child := range value {
			foundPath, found, complete := localReferencePath(child, path+"[]", remaining)
			if !complete || found {
				return foundPath, found, complete
			}
		}
	}
	return "", false, true
}

func consumeCatalogNodes(remaining *int, count int) bool {
	if remaining == nil || count < 0 || count > *remaining {
		return false
	}
	*remaining -= count
	return true
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}
