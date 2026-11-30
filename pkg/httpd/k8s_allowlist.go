package httpd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jumpserver-dev/sdk-go/model"
	"github.com/jumpserver/koko/pkg/proxy"
	"github.com/jumpserver/koko/pkg/srvconn"
)

// k8sTokenConnectOptions captures the k8s scope fields that ride on a
// connection token's connect_options. It is fed to JMService.WithResponse so
// the same request that loads the ConnectToken also decodes these fields.
type k8sTokenConnectOptions struct {
	ConnectOptions proxy.K8sAllowlist `json:"connect_options"`
}

func (o *k8sTokenConnectOptions) allowlist() *proxy.K8sAllowlist {
	if o.ConnectOptions.Empty() {
		return nil
	}
	return &o.ConnectOptions
}

// restrictedK8sAccount reports whether the account only accepts pod-scoped
// connection tokens. Configured with KOKO_K8S_RESTRICT_ACCOUNTS, a comma
// separated list of account names or usernames.
func restrictedK8sAccount(account *model.Account) bool {
	list := os.Getenv("KOKO_K8S_RESTRICT_ACCOUNTS")
	if list == "" || account == nil {
		return false
	}
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if name == account.Name || name == account.Username {
			return true
		}
	}
	return false
}

// checkK8sAllowlist enforces the pod scope of the connection token on
// terminal creation. Tokens for restricted accounts without a scope are
// rejected, so users cannot reach the cluster through self-created tokens.
func (userCon *UserWebsocket) checkK8sAllowlist(namespace, pod, container string) error {
	token := userCon.ConnectToken
	if token == nil || token.Protocol != srvconn.ProtocolK8s {
		return nil
	}
	if al := userCon.k8sAllowlist; al != nil {
		if !al.Matches(namespace, pod, container) {
			return fmt.Errorf("pod %s/%s/%s is outside this token's scope", namespace, pod, container)
		}
		return nil
	}
	if restrictedK8sAccount(&token.Account) {
		return errors.New("this account requires a pod-scoped connection token")
	}
	return nil
}
