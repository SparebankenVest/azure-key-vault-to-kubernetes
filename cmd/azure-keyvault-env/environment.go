package main

import (
	"fmt"
	"strings"

	"github.com/SparebankenVest/azure-key-vault-to-kubernetes/pkg/akv2k8s"
	"k8s.io/klog/v2"
)

type EnvSecret struct {
	akvsName string
	query    string
	index    int
}

func parseEnvVars(envVars []string) (map[string]EnvSecret, error) {
	result := make(map[string]EnvSecret)
	for index, envVar := range envVars {
		parts := strings.SplitN(envVar, "=", 2)
		if len(parts) != 2 {
			klog.ErrorS(fmt.Errorf("error splitting env var"), "env variable not properly formatted", "index", index)
			continue
		}

		name := parts[0]
		value := parts[1]
		match := akv2k8s.EnvReference.FindStringSubmatch(value)
		if len(match) == 0 {
			continue
		}

		klog.V(4).InfoS("found env var to get azure key vault secret for", "env", name)

		akvsName := match[1]
		klog.V(4).InfoS("azure key vault secret name found", "akvsName", akvsName)

		if akvsName == "" {
			err := fmt.Errorf("error extracting secret name")
			klog.ErrorS(err, "env variable not properly formatted", "env", name)
			return nil, err
		}

		var query string
		if len(match) == 5 {
			query = match[4]
		} else {
			query = ""
		}

		result[name] = EnvSecret{
			akvsName: akvsName,
			query:    query,
			index:    index,
		}
	}

	return result, nil
}
