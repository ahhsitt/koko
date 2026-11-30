package proxy

// K8sAllowlist carries the pod scope attached to a connection token via
// connect_options (k8s_namespace / k8s_pod / k8s_container). It is set by an
// integration service when minting super-connection-tokens; koko enforces it
// on both the resource tree and the terminal connection.
type K8sAllowlist struct {
	Namespace string `json:"k8s_namespace"`
	Pod       string `json:"k8s_pod"`
	// Container is optional: empty means every container of the pod.
	Container string `json:"k8s_container"`
}

// Empty reports whether no scope was attached to the token.
func (a *K8sAllowlist) Empty() bool {
	return a == nil || (a.Namespace == "" && a.Pod == "" && a.Container == "")
}

// Matches reports whether the requested target falls inside the allowed scope.
func (a *K8sAllowlist) Matches(namespace, pod, container string) bool {
	if a.Empty() {
		return false
	}
	if namespace != a.Namespace || pod != a.Pod {
		return false
	}
	if a.Container != "" && container != a.Container {
		return false
	}
	return true
}
