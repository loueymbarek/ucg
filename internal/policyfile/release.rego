# Decides whether a release may proceed. UCG has this file built in.
#
# input            facts that the server checked itself: project, environment, level, and
#                  whether the pipeline's identity says who started the run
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

allow if level_is_enough

allow if would_deny

# The mode only relaxes the level and the approvals. The environment must exist and list the project.
default would_deny := false

would_deny if {
	level_is_too_low
	mode_allows_it
}

would_deny if {
	level_is_enough
	approvals >= 1
	mode_allows_it
}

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

level_reason := {
	"code": "LEVEL_TOO_LOW",
	"text": sprintf("this environment needs assurance level L%d, the request has L%d", [data.environments[input.environment].min_level, input.level]),
}

approval_reason := {
	"code": "APPROVAL_MISSING",
	"text": sprintf("this environment needs %d human approval(s), and this mode does not wait for them", [approvals]),
}

approval_is_missing if {
	mode_allows_it
	approvals >= 1
}

reasons := [level_reason] if {
	level_is_too_low
	not approval_is_missing
}

reasons := [level_reason, approval_reason] if {
	level_is_too_low
	approval_is_missing
}

reasons := [approval_reason] if {
	level_is_enough
	approval_is_missing
}
