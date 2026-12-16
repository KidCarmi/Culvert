package surface

// Class names. The requirements of each class live in classRules, in this
// code, built from the base branch: a pull request cannot introduce a laxer
// class or relax an existing one by editing the manifest.
const (
	ClassCustomerManaged   = "customer_managed"
	ClassAdvancedAdmin     = "advanced_admin"
	ClassBootstrap         = "bootstrap"
	ClassInternalInvariant = "internal_invariant"
	ClassSecret            = "secret"
	ClassBreakGlass        = "break_glass"
	ClassReadonlyState     = "readonly_state"
	ClassOperationalAction = "operational_action"
	ClassDependency        = "dependency"
	// ClassUnclassified is the migration class: the frozen baseline of
	// declarations that predate the contract. It may never gain entries or
	// claims; reclassifying out of it is always allowed.
	ClassUnclassified = "unclassified"
)

// Surface names a capability may declare.
const (
	SurfaceAPIRead        = "api_read"
	SurfaceAPIWrite       = "api_write"
	SurfaceGUI            = "gui"
	SurfaceEffectiveState = "effective_state"
)

// classRule is the fixed, code-owned policy for one class.
type classRule struct {
	requiredSurfaces  []string
	forbiddenSurfaces []string
	requiredTests     []string
	claimKinds        []string // allowed declaration kinds; empty = any
	needRationale     bool
	needDoc           bool
	// lowRequirement marks a class whose entry is an exemption in disguise:
	// entering it, changing into it or adding claims to it needs a signed
	// owner approval bound to the capability's digest (design §5.4).
	lowRequirement bool
}

var managedTests = []string{"applies", "rbac", "audit", "persists", "invalid"}

// classRules is the class requirement table of design §5.1 (nine classes plus
// the migration class).
var classRules = map[string]classRule{
	ClassCustomerManaged: {
		requiredSurfaces: []string{SurfaceAPIRead, SurfaceAPIWrite, SurfaceGUI, SurfaceEffectiveState},
		requiredTests:    append(append([]string{}, managedTests...), "gui"),
	},
	ClassAdvancedAdmin: {
		requiredSurfaces: []string{SurfaceAPIRead, SurfaceAPIWrite, SurfaceEffectiveState},
		requiredTests:    managedTests,
	},
	ClassBootstrap: {
		requiredSurfaces:  []string{SurfaceEffectiveState},
		forbiddenSurfaces: []string{SurfaceAPIWrite, SurfaceGUI},
		claimKinds:        []string{KindEnv, KindFlag, KindFile},
		needDoc:           true,
		lowRequirement:    true,
	},
	ClassInternalInvariant: {
		forbiddenSurfaces: []string{SurfaceAPIRead, SurfaceAPIWrite, SurfaceGUI},
		needRationale:     true,
		lowRequirement:    true,
	},
	ClassSecret: {
		forbiddenSurfaces: []string{SurfaceAPIRead, SurfaceGUI},
		requiredTests:     []string{"redacted"},
		needDoc:           true,
		lowRequirement:    true,
	},
	ClassBreakGlass: {
		requiredSurfaces:  []string{SurfaceEffectiveState},
		forbiddenSurfaces: []string{SurfaceAPIWrite, SurfaceGUI},
		requiredTests:     []string{"surfaced"},
		claimKinds:        []string{KindEnv, KindFlag},
		needRationale:     true,
		needDoc:           true,
		lowRequirement:    true,
	},
	// readonly_state and operational_action are route-only: a setting is
	// never "status", and an env/flag/file claim here would be an unsigned
	// way around the low-requirement classes (ASTRA round 1).
	ClassReadonlyState: {
		requiredSurfaces:  []string{SurfaceAPIRead},
		forbiddenSurfaces: []string{SurfaceAPIWrite},
		claimKinds:        []string{KindRoute},
	},
	ClassOperationalAction: {
		requiredSurfaces: []string{SurfaceAPIWrite},
		requiredTests:    []string{"rbac", "audit"},
		claimKinds:       []string{KindRoute},
	},
	// dependency claims a module that executes in a product binary but lies
	// outside the checkout, so discovery does not analyse it (ASTRA round 4).
	ClassDependency: {
		claimKinds:     []string{KindModule},
		needRationale:  true,
		lowRequirement: true,
	},
	ClassUnclassified: {},
}

// isManaged reports whether a class is operator-managed through the admin API.
func isManaged(class string) bool {
	return class == ClassCustomerManaged || class == ClassAdvancedAdmin
}

// claimsOptional reports whether a class may exist without claiming a
// discovered declaration (an action or status surface that only exists as a
// route of another component).
func claimsOptional(class string) bool {
	return class == ClassOperationalAction || class == ClassReadonlyState
}
