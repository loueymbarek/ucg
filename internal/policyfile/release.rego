# Decides whether a release may proceed. UCG has this file built in.
#
# input            facts that the server checked itself: project, environment, level
# data.environments the environments of policy.json
#
# Everything is denied unless a rule below allows it. The server also denies when
# this policy gives an error, no answer, or an answer it does not understand.
package ucg.release

decision := {
	"allow": allow,
	"would_deny": would_deny,
	"reasons": reasons,
	"obligations": [],
}

default allow := false

allow if level_is_enough

allow if would_deny

# The mode only relaxes the level. The environment must exist and list the project.
default would_deny := false

would_deny if {
	level_is_too_low
	mode_allows_it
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

reasons := [{
	"code": "LEVEL_TOO_LOW",
	"text": sprintf("this environment needs assurance level L%d, the request has L%d", [data.environments[input.environment].min_level, input.level]),
}] if {
	level_is_too_low
}
