package secauto.response_test

import data.secauto.response
import rego.v1

request := {
	"incident": {"scenario": "ssh_bruteforce", "resource": "victim", "evidence": ["host", "network", "config"]},
	"target": {
		"project_id": "lab", "vm_id": "vm1", "vm_name": "victim",
		"user_id": null, "group_ids": ["g1"], "group_names": ["web"], "shared_rule": false,
	},
	"context": {
		"allowed_projects": ["lab"],
		"protected": {"vms": ["bastion"], "users": ["admin"], "groups": ["mgmt-group"]},
	},
}

with_value(path, value) := json.patch(request, [{"op": "replace", "path": path, "value": value}])

test_each_scenario_gets_its_action_and_approval if {
	expected := {
		"ssh_bruteforce": ["quarantine_vm", true],
		"cryptominer": ["quarantine_vm", true],
		"lateral_movement": ["restrict_lateral", true],
		"data_exfiltration": ["restrict_outbound", false],
		"stolen_credential": ["revoke_access", true],
		"exposed_admin": ["remove_rule", false],
	}
	every scenario, want in expected {
		got := response.decision with input as with_value("/incident/scenario", scenario)
		got.allow
		[got.action, got.requires_approval] == want
	}
}

test_unknown_scenario_is_refused if {
	got := response.decision with input as with_value("/incident/scenario", "something_else")
	not got.allow
}

test_empty_input_is_refused if {
	got := response.decision with input as {}
	not got.allow
	got.requires_approval
}

test_other_projects_are_refused if {
	got := response.decision with input as with_value("/target/project_id", "production")
	not got.allow
}

test_host_evidence_alone_is_refused if {
	got := response.decision with input as with_value("/incident/evidence", ["host"])
	not got.allow
}

test_one_outside_source_alone_is_refused if {
	got := response.decision with input as with_value("/incident/evidence", ["network"])
	not got.allow
}

test_protected_vm_is_refused_by_name_or_id if {
	by_name := response.decision with input as with_value("/target/vm_name", "bastion")
	not by_name.allow
	by_id := response.decision with input as with_value("/target/vm_id", "bastion")
	not by_id.allow
	some reason in by_name.reasons
	contains(reason, "protected")
}

test_protected_user_is_refused if {
	got := response.decision with input as with_value("/target/user_id", "admin")
	not got.allow
}

test_protected_group_is_refused if {
	got := response.decision with input as with_value("/target/group_ids", ["g1", "mgmt-group"])
	not got.allow
}

test_missing_protection_list_is_refused if {
	got := response.decision with input as json.remove(request, ["/context/protected"])
	not got.allow
}

test_removing_a_shared_rule_needs_approval if {
	shared := json.patch(request, [
		{"op": "replace", "path": "/incident/scenario", "value": "exposed_admin"},
		{"op": "replace", "path": "/target/shared_rule", "value": true},
	])
	got := response.decision with input as shared
	got.allow
	got.requires_approval
}

test_protected_group_is_refused_by_name if {
	got := response.decision with input as with_value("/target/group_names", ["web", "mgmt-group"])
	not got.allow
}

test_a_refusal_lists_only_why_it_was_refused if {
	got := response.decision with input as with_value("/target/vm_name", "bastion")
	got.reasons == ["VM bastion is protected"]
}
