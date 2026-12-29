package client

import "testing"

func TestVaultEndpoints(t *testing.T) {
	for _, suffix := range []string{"vault.azure.net", "vault.azure.cn", "vault.usgovcloudapi.net", "vault.microsoftazure.de"} {
		service := azureKeyVaultService{keyVaultDNSSuffix: suffix}
		if got, err := service.vaultNameToURL("test-kv"); err != nil || got != "https://test-kv."+suffix {
			t.Errorf("%s: %v", got, err)
		}
	}
	for _, name := range []string{"", "a.b", "a/b", "a@b", "a--b", "bad-", "a?b", "a:b"} {
		if _, err := (&azureKeyVaultService{}).vaultNameToURL(name); err == nil {
			t.Errorf("accepted invalid name %q", name)
		}
	}
	if _, err := (&azureKeyVaultService{keyVaultDNSSuffix: "example.org"}).vaultNameToURL("test-kv"); err == nil {
		t.Fatal("accepted untrusted suffix")
	}
}
