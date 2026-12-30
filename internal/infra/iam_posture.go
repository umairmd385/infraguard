package infra

// IAMPosture records observed policy statements and identity metadata. It does
// not describe effective authorization, which also depends on external policy.
type IAMPosture struct {
	PasswordPolicy           *IAMPasswordPolicy `json:"password_policy,omitempty"`
	PasswordPolicyConfigured *bool              `json:"password_policy_configured,omitempty"`
	Principals               []IAMPrincipal     `json:"principals"`
	Observations             []IAMObservation   `json:"observations"`
}
type IAMPasswordPolicy struct {
	MinimumLength    int  `json:"minimum_length"`
	RequireSymbols   bool `json:"require_symbols"`
	RequireNumbers   bool `json:"require_numbers"`
	RequireUppercase bool `json:"require_uppercase"`
	RequireLowercase bool `json:"require_lowercase"`
}
type IAMPrincipal struct {
	ConsoleAccess *bool    `json:"console_access,omitempty"`
	MFADevices    *int     `json:"mfa_devices,omitempty"`
	ActiveKeys    *int     `json:"active_keys,omitempty"`
	OldActiveKeys *int     `json:"old_active_keys,omitempty"`
	ARN           string   `json:"arn"`
	Kind          string   `json:"kind"`
	Boundary      string   `json:"boundary,omitempty"`
	Groups        []string `json:"groups,omitempty"`
	Policies      []string `json:"policies,omitempty"`
}
type IAMObservation struct {
	Principal     string `json:"principal"`
	Policy        string `json:"policy"`
	Signal        string `json:"signal"`
	Conditional   bool   `json:"conditional"`
	PolicyHasDeny bool   `json:"policy_has_deny"`
}
