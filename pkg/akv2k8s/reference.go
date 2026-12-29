package akv2k8s

import "regexp"

// EnvReference is shared by admission and the injector so only references
// understood by the executable cause registry inspection and mutation.
var EnvReference = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,253}[a-zA-Z0-9])?)@azurekeyvault(\?([a-zA-Z_][a-zA-Z0-9_\.]*)?)?$`)
