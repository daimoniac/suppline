package catalog

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/daimoniac/suppline/internal/config"
	"github.com/daimoniac/suppline/internal/types"
)

// RequeueScope says which current images of a repository a decision change
// can affect, and so which of them must be rescanned.
type RequeueScope struct {
	// All rescans every current image: the policy, a VEX source toggle, the
	// cooldown or a malicious-package statement changed, or the repository is new.
	All bool
	// IDs are the vulnerability IDs whose VEX statements changed. Only an image
	// whose latest scan has one of these findings can get a different verdict.
	IDs []string
}

// DecisionDelta maps each repository whose decision changed to the images it
// affects. Unchanged repositories are absent.
type DecisionDelta map[string]RequeueScope

// Repositories lists the changed repositories in order.
func (d DecisionDelta) Repositories() []string {
	repositories := make([]string, 0, len(d))
	for repository := range d {
		repositories = append(repositories, repository)
	}
	sort.Strings(repositories)
	return repositories
}

// decision is one repository's decision split into the part that affects every
// image and its VEX statements, which affect only images with that finding.
type decision struct {
	whole      string
	statements map[string]string
}

func decisionsOf(cfg *config.RegsyncConfig, withReleases bool) map[string]decision {
	out := map[string]decision{}
	if cfg == nil {
		return out
	}
	for _, repository := range cfg.GetTargetRepositories() {
		policy, evidence := effectiveIn(cfg, repository)
		var whole strings.Builder
		if policy != nil {
			fmt.Fprintf(&whole, "%s\n%s\n", policy.Expression, policy.FailureMessage)
		}
		fmt.Fprintf(&whole, "vexrepo=%t\nvexoci=%t\n", evidence.UseVEXRepo, evidence.UseVEXOCI)
		whole.WriteString(fingerprintCooldown(cfg, repository, withReleases))
		statements := make(map[string]string, len(evidence.VEXStatements))
		for _, statement := range evidence.VEXStatements {
			statements[statement.ID] = fingerprintStatement(statement)
		}
		out[repository] = decision{whole: whole.String(), statements: statements}
	}
	return out
}

func fingerprintStatement(statement types.VEXStatement) string {
	expires := ""
	if statement.ExpiresAt != nil {
		expires = strconv.FormatInt(*statement.ExpiresAt, 10)
	}
	return fmt.Sprintf("%s\t%s\t%s\t%s", statement.State, statement.Justification, expires, statement.Detail)
}

// decisionDelta compares two sets of decisions. A repository that is new, or
// whose policy, VEX sources or cooldown changed, needs every image rescanned.
// One whose VEX statements alone changed needs only the images that have one of
// the changed IDs, unless one of them is a malicious-package ID: those findings
// are not vulnerability findings, so every image is rescanned.
func decisionDelta(before, after map[string]decision) DecisionDelta {
	delta := DecisionDelta{}
	for repository, next := range after {
		previous, ok := before[repository]
		if !ok || previous.whole != next.whole {
			delta[repository] = RequeueScope{All: true}
			continue
		}
		var ids []string
		malicious := false
		for id, fingerprint := range next.statements {
			if previous.statements[id] != fingerprint {
				ids = append(ids, id)
			}
		}
		for id := range previous.statements {
			if _, kept := next.statements[id]; !kept {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			continue
		}
		for _, id := range ids {
			if types.IsMaliciousID(id) {
				malicious = true
			}
		}
		if malicious {
			delta[repository] = RequeueScope{All: true}
			continue
		}
		sort.Strings(ids)
		delta[repository] = RequeueScope{IDs: ids}
	}
	return delta
}

// DecisionDeltaOf is DecisionChanges with the images each change affects.
func DecisionDeltaOf(prev, next *config.RegsyncConfig) DecisionDelta {
	return decisionDelta(decisionsOf(prev, false), decisionsOf(next, false))
}

// ReplaceDelta is Replace with the images each change affects.
func (c *ConfigCatalog) ReplaceDelta(next *config.RegsyncConfig) DecisionDelta {
	if c == nil || next == nil {
		return DecisionDelta{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	before := decisionsOf(c.config, true)
	c.publishLocked(next)
	return decisionDelta(before, decisionsOf(c.config, true))
}
