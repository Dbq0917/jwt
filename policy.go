package jwt

import "time"

// IssuerPolicy holds the tenant-specific parsing policy associated with a
// verified issuer (iss). It allows a single shared [Parser] to enforce
// different clock-skew tolerances, signing algorithms and audiences per
// tenant instead of having to relax these settings to the most permissive
// value for every token.
//
// A policy is only consulted after the token signature has been verified.
type IssuerPolicy struct {
	// Leeway overrides the parser-wide leeway (see [WithLeeway]) for
	// tokens of this issuer. A zero value keeps the parser-wide leeway.
	Leeway time.Duration

	// AllowedMethods restricts the acceptable signing methods (alg) for
	// tokens of this issuer. When empty, the parser-wide
	// [WithValidMethods] setting applies.
	AllowedMethods []string

	// Audiences requires at least one of the given audiences to be
	// present in the token. When empty, no audience check beyond the
	// parser-wide [WithAudience] setting is performed.
	Audiences []string
}

// PolicyResolver maps the issuer (iss) of a signature-verified token to the
// [IssuerPolicy] of the corresponding tenant. The returned bool must be
// false for unknown issuers, in which case the token is rejected.
//
// Implementations must be safe for concurrent use, because a single
// [Parser] may call the resolver from many goroutines.
type PolicyResolver func(issuer string) (IssuerPolicy, bool)

// WithIssuerPolicyResolver configures the parser to look up a
// tenant-specific [IssuerPolicy] based on the token's issuer after the
// signature has been verified. Tokens whose issuer cannot be resolved are
// rejected.
func WithIssuerPolicyResolver(resolver PolicyResolver) ParserOption {
	return func(p *Parser) {
		p.policyResolver = resolver
	}
}

// WithIssuerPolicies is a convenience wrapper around
// [WithIssuerPolicyResolver] for the common case where policies are known
// ahead of time and keyed by issuer. The map is copied and the resulting
// resolver is safe for concurrent use.
func WithIssuerPolicies(policies map[string]IssuerPolicy) ParserOption {
	resolver := make(PolicyResolverMap, len(policies))
	for issuer, policy := range policies {
		resolver[issuer] = policy
	}

	return WithIssuerPolicyResolver(resolver.Resolve)
}

// PolicyResolverMap is an [IssuerPolicy] collection keyed by issuer that can
// be used as a concurrency-safe [PolicyResolver].
type PolicyResolverMap map[string]IssuerPolicy

// Resolve implements [PolicyResolver]. It returns false for any issuer that
// is not present in the map.
func (m PolicyResolverMap) Resolve(issuer string) (IssuerPolicy, bool) {
	policy, ok := m[issuer]
	return policy, ok
}
