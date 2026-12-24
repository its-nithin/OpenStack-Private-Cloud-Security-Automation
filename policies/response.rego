# Decides the response to an incident. Anything not explicitly allowed is refused.
package secauto.response

import rego.v1

# The response for each scenario.
responses := {
	"ssh_bruteforce": "quarantine_vm",
	"cryptominer": "quarantine_vm",
	"lateral_movement": "restrict_lateral",
	"data_exfiltration": "restrict_outbound",
	"stolen_credential": "revoke_access",
	"exposed_admin": "remove_rule",
}

# A person must approve these. The other two act at once: restrict_outbound because data is
# leaving while someone decides, and the VM keeps serving inbound traffic; remove_rule because
# it takes away only the rule that should not be there.
high_impact := {"quarantine_vm", "restrict_lateral", "revoke_access"}

action := responses[input.incident.scenario]

evidence := {e | some e in input.incident.evidence}

default decision := {
	"allow": false,
	"action": null,
	"requires_approval": true,
	"reasons": ["the request is incomplete or the scenario has no response"],
}

decision := {
	"allow": count(refusals) == 0,
	"action": action,
	"requires_approval": needs_approval,
	"reasons": sort(reasons),
} if {
	action
	input.target.project_id
	is_array(input.target.group_ids)
	is_array(input.target.group_names)
	is_array(input.context.allowed_projects)
	is_array(input.context.protected.vms)
	is_array(input.context.protected.users)
	is_array(input.context.protected.groups)
}

reasons := refusals if count(refusals) > 0

reasons := approval_reasons if count(refusals) == 0

default needs_approval := false

needs_approval if count(approval_reasons) > 0

approval_reasons contains sprintf("%s has high impact", [action]) if action in high_impact

approval_reasons contains "the rule is on a security group that other ports use" if {
	action == "remove_rule"
	input.target.shared_rule
}

refusals contains "the resource is outside the allowed projects" if {
	not input.target.project_id in input.context.allowed_projects
}

refusals contains "at least two types of evidence are needed" if count(evidence) < 2

refusals contains "evidence from outside the VM is needed" if {
	not "network" in evidence
	not "config" in evidence
}

refusals contains sprintf("VM %s is protected", [input.target.vm_name]) if {
	some id in [input.target.vm_id, input.target.vm_name]
	id in input.context.protected.vms
}

refusals contains sprintf("user %s is protected", [id]) if {
	some id in [object.get(input.target, "user_id", null), object.get(input.target, "user_name", null)]
	id in input.context.protected.users
}

refusals contains sprintf("security group %s is protected", [id]) if {
	some id in array.concat(input.target.group_ids, input.target.group_names)
	id in input.context.protected.groups
}
