# Decides whether a release may proceed. UCG has this file built in.
#
# input            facts that the server checked itself: project, environment, level, whether
#                  the pipeline's identity says who started the run, and the state of each required check
# data.environments the environments of policy.json
#
# Everything is denied unless a rule below allows it. The server also denies when
# this policy gives an error, no answer, or an answer it does not understand.
package ucg.release

decision := {
	"allow": allow,
	"would_deny": would_deny,
	"reasons": reasons,
	"approvals": approvals,
	"obligations": obligations,
}

default allow := false

allow if {
	level_is_enough
	checks_are_good
}

allow if would_deny

# The mode only relaxes the level, the checks and the approvals. The environment must exist and list the project.
default would_deny := false

would_deny if {
	something_is_weak
	mode_allows_it
}

something_is_weak if level_is_too_low

something_is_weak if count(check_reasons) > 0

something_is_weak if approvals >= 1

# A required check that the server says nothing about is not good.
checks_are_good if {
	project_is_listed
	count(check_reasons) == 0
}

check_reasons := [reason |
	project_is_listed
	some name, _ in data.environments[input.environment].checks
	not is_good(name)
	reason := {"code": "CHECK_NOT_VERIFIED", "text": sprintf("the check %q is %s", [name, state_of(name)])}
]

is_good(name) if {
	some c in input.checks
	c.name == name
	c.state in {"VERIFIED", "NOT_APPLICABLE"}
	not is_bad(name)
}

# Also when the server says two things about one check.
is_bad(name) if {
	some c in input.checks
	c.name == name
	not c.state in {"VERIFIED", "NOT_APPLICABLE"}
}

state_of(name) := c.text if {
	some c in input.checks
	c.name == name
} else := "MISSING"

# How many people must approve. When nobody knows who started the run, two different
# people are needed: at least one of them is then not the requester.
approvals := 0 if not project_is_listed

approvals := data.environments[input.environment].approvals if {
	project_is_listed
	input.starter_known
}

approvals := 0 if {
	project_is_listed
	not input.starter_known
	data.environments[input.environment].approvals == 0
}

approvals := 2 if {
	project_is_listed
	not input.starter_known
	data.environments[input.environment].approvals >= 1
}

default obligations := []

obligations := ["HUMAN_APPROVAL"] if {
	level_is_enough
	checks_are_good
	approvals >= 1
	not mode_allows_it
}

mode_allows_it if data.environments[input.environment].mode in {"observe", "warn"}

mode_allows_it if {
	data.environments[input.environment].mode == "canary"
	not input.project in data.environments[input.environment].canary
}

environment_exists if data.environments[input.environment]

project_is_listed if input.project in data.environments[input.environment].projects

level_is_enough if {
	project_is_listed
	input.level >= data.environments[input.environment].min_level
}

level_is_too_low if {
	project_is_listed
	input.level < data.environments[input.environment].min_level
}

default reasons := []

reasons := [{
	"code": "ENVIRONMENT_UNKNOWN",
	"text": "environment is not defined in the policy",
}] if {
	not environment_exists
}

reasons := [{
	"code": "PROJECT_NOT_ALLOWED",
	"text": "project is not allowed in this environment",
}] if {
	environment_exists
	not project_is_listed
}

reasons := array.concat(array.concat(level_reasons, check_reasons), approval_reasons) if project_is_listed

default level_reasons := []

level_reasons := [{
	"code": "LEVEL_TOO_LOW",
	"text": sprintf("this environment needs assurance level L%d, the request has L%d", [data.environments[input.environment].min_level, input.level]),
}] if {
	level_is_too_low
}

default approval_reasons := []

approval_reasons := [{
	"code": "APPROVAL_MISSING",
	"text": sprintf("this environment needs %d human approval(s), and this mode does not wait for them", [approvals]),
}] if {
	mode_allows_it
	approvals >= 1
}
