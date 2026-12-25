package main

import rego.v1

# ---- small plans to test with ----

change(type, name, after) := {
	"address": concat(".", [type, name]), "mode": "managed", "type": type, "name": name,
	"change": {"actions": ["create"], "after": after},
}

plan(changes, resources) := {
	"format_version": "1.2",
	"resource_changes": changes,
	"configuration": {"root_module": {"resources": resources}},
}

points(type, name, bucket) := {
	"type": type, "name": name,
	"expressions": {"bucket": {"references": [sprintf("aws_s3_bucket.%s.id", [bucket]), sprintf("aws_s3_bucket.%s", [bucket])]}},
}

all_blocked := {
	"block_public_acls": true, "block_public_policy": true,
	"ignore_public_acls": true, "restrict_public_buckets": true,
}

pab := "aws_s3_bucket_public_access_block"

sse := "aws_s3_bucket_server_side_encryption_configuration"

good_bucket := plan(
	[change("aws_s3_bucket", "a", {}), change(pab, "a", all_blocked), change(sse, "a", {})],
	[points(pab, "a", "a"), points(sse, "a", "a")],
)

one(type, after) := plan([change(type, "x", after)], [])

ids(p) := {split(msg, " ")[0] | some msg in deny with input as p}

# ---- the input ----

test_something_that_is_not_a_plan_is_refused if {
	count(deny) > 0 with input as {}
	count(deny) > 0 with input as {"resource_changes": []}
}

test_an_empty_plan_is_fine if count(deny) == 0 with input as plan([], [])

# ---- buckets ----

test_a_protected_bucket_passes if ids(good_bucket) == set()

test_a_bare_bucket_fails_both_rules if ids(one("aws_s3_bucket", {})) == {"STORAGE-1", "ENCRYPT-1"}

test_every_one_of_the_four_blocks_is_needed if {
	every flag in object.keys(all_blocked) {
		weak := object.union(all_blocked, {flag: false})
		ids(plan(
			[change("aws_s3_bucket", "a", {}), change(pab, "a", weak), change(sse, "a", {})],
			[points(pab, "a", "a"), points(sse, "a", "a")],
		)) == {"STORAGE-1"}
	}
}

test_protecting_one_bucket_does_not_cover_another if {
	p := plan(
		array.concat(good_bucket.resource_changes, [change("aws_s3_bucket", "b", {})]),
		good_bucket.configuration.root_module.resources,
	)
	found := deny with input as p
	count(found) == 2
	every msg in found { contains(msg, "aws_s3_bucket.b:") }
}

test_a_bucket_inside_a_module_is_matched_within_that_module if {
	inside := [object.union(rc, {"module_address": "module.data[\"eu\"]"}) | some rc in good_bucket.resource_changes]
	config := {"root_module": {"module_calls": {"data": {"module": good_bucket.configuration.root_module}}}}
	ids({"format_version": "1.2", "resource_changes": inside, "configuration": config}) == set()

	# the same names in another module protect nothing here
	mixed := array.concat([change("aws_s3_bucket", "a", {})], array.slice(inside, 1, 3))
	ids({"format_version": "1.2", "resource_changes": mixed, "configuration": config}) == {"STORAGE-1", "ENCRYPT-1"}
}

test_a_bucket_being_deleted_is_ignored if {
	gone := {"address": "aws_s3_bucket.x", "mode": "managed", "type": "aws_s3_bucket", "name": "x", "change": {"actions": ["delete"], "after": null}}
	ids(plan([gone], [])) == set()
}

test_a_public_acl_fails if {
	ids(one("aws_s3_bucket_acl", {"acl": "public-read"})) == {"STORAGE-2"}
	ids(one("aws_s3_bucket_acl", {"acl": "private"})) == set()
}

# ---- databases and disks ----

test_a_database_must_be_encrypted_and_private if {
	ids(one("aws_db_instance", {"storage_encrypted": true, "publicly_accessible": false})) == set()
	ids(one("aws_db_instance", {"storage_encrypted": false, "publicly_accessible": true})) == {"ENCRYPT-2", "NETWORK-1"}
}

test_a_value_the_plan_does_not_know_is_not_compliant if {
	ids(one("aws_db_instance", {})) == {"ENCRYPT-2", "NETWORK-1"}
	ids(one("aws_ebs_volume", {"encrypted": null})) == {"ENCRYPT-2"}
}

# ---- network ----

opened(from, to) := one("aws_security_group", {"ingress": [{"from_port": from, "to_port": to, "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []}]})

test_ports_open_to_the_internet if {
	ids(opened(443, 443)) == set()
	ids(opened(22, 22)) == {"NETWORK-2"}
	ids(opened(443, 5432)) == {"NETWORK-2"}
	ids(one("aws_vpc_security_group_ingress_rule", {"cidr_ipv6": "::/0", "from_port": 5432, "to_port": 5432})) == {"NETWORK-2"}
	ids(one("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "-1"})) == {"NETWORK-2"}
	ids(one("aws_security_group_rule", {"type": "ingress", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]})) == {"NETWORK-2"}
	ids(one("aws_security_group_rule", {"type": "egress", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]})) == set()
}

# ---- access ----

allows(action) := one("aws_iam_policy", {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]})})

test_policies_that_allow_everything if {
	ids(allows("*")) == {"ACCESS-1"}
	ids(allows(["s3:GetObject", "bedrock:*"])) == {"ACCESS-1"}
	ids(allows(["s3:GetObject", "s3:List*"])) == set()
}

test_a_policy_not_known_yet_is_a_warning if {
	p := one("aws_iam_policy", {})
	ids(p) == set()
	count(warn) == 1 with input as p
}
