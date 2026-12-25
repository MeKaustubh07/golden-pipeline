# Rules a Terraform plan must meet before it may be applied.
#
# The plan is read, not the source files: it is what Terraform will actually do, with
# every variable filled in. Two principles run through the rules:
#
#   A value that is not known is not compliant. If the plan cannot show that storage
#   is encrypted, the rule fails.
#   Existing resources count too, not only changed ones.
package main

import rego.v1

# ---- the input must be a plan at all ------------------------------------------------
# An empty or wrong file has nothing in it to object to, and would pass every rule.

deny contains "input is not a Terraform plan (use: terraform show -json PLAN)" if {
	not input.format_version
}

deny contains "input is not a Terraform plan (use: terraform show -json PLAN)" if {
	not input.configuration
}

# every managed resource that will exist after the plan is applied
planned contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.change.after != null
}

# ---- which resource protects which bucket --------------------------------------------
# A bucket's protections are separate resources that point at it. Before the first apply
# the bucket has no ID, so the link is read from the configuration.

module_of(rc) := regex.replace(object.get(rc, "module_address", ""), `\[[^\]]*\]`, "")

configured contains {"module": module, "resource": resource} if {
	[path, resource] := walk(input.configuration)
	path[count(path) - 2] == "resources"
	module := concat(".", [name |
		some i
		path[i] == "module_calls"
		name := concat(".", ["module", path[i + 1]])
	])
}

points_at(protection, bucket) if {
	some c in configured
	c.module == module_of(protection)
	c.resource.type == protection.type
	c.resource.name == protection.name
	some ref in c.resource.expressions.bucket.references
	ref == concat(".", ["aws_s3_bucket", bucket.name])
}

points_at(protection, bucket) if protection.change.after.bucket == bucket.change.after.bucket

protections(bucket, type) := {p |
	some p in planned
	p.type == type
	module_of(p) == module_of(bucket)
	points_at(p, bucket)
}

# ---- no public storage ----------------------------------------------------------------

blocks_everything(p) if {
	p.change.after.block_public_acls == true
	p.change.after.block_public_policy == true
	p.change.after.ignore_public_acls == true
	p.change.after.restrict_public_buckets == true
}

blocked(bucket) if {
	some p in protections(bucket, "aws_s3_bucket_public_access_block")
	blocks_everything(p)
}

deny contains msg if {
	some b in planned
	b.type == "aws_s3_bucket"
	not blocked(b)
	msg := sprintf("STORAGE-1 %s: public access is not fully blocked", [b.address])
}

deny contains msg if {
	some a in planned
	a.type == "aws_s3_bucket_acl"
	startswith(a.change.after.acl, "public-")
	msg := sprintf("STORAGE-2 %s: public ACL %q", [a.address, a.change.after.acl])
}

# ---- encryption at rest -----------------------------------------------------------------

deny contains msg if {
	some b in planned
	b.type == "aws_s3_bucket"
	count(protections(b, "aws_s3_bucket_server_side_encryption_configuration")) == 0
	msg := sprintf("ENCRYPT-1 %s: no encryption configuration", [b.address])
}

encryption_flag := {
	"aws_db_instance": "storage_encrypted",
	"aws_rds_cluster": "storage_encrypted",
	"aws_ebs_volume": "encrypted",
	"aws_efs_file_system": "encrypted",
}

deny contains msg if {
	some r in planned
	flag := encryption_flag[r.type]
	object.get(r.change.after, flag, null) != true
	msg := sprintf("ENCRYPT-2 %s: %s is not true", [r.address, flag])
}

# ---- network ------------------------------------------------------------------------------

deny contains msg if {
	some r in planned
	r.type in {"aws_db_instance", "aws_rds_cluster_instance"}
	object.get(r.change.after, "publicly_accessible", null) != false
	msg := sprintf("NETWORK-1 %s: publicly_accessible is not false", [r.address])
}

anywhere := {"0.0.0.0/0", "::/0"}

web_only(from, to) if {
	from == to
	from in {80, 443}
}

open_ingress contains {"address": r.address, "from": rule.from_port, "to": rule.to_port} if {
	some r in planned
	r.type == "aws_security_group"
	some rule in r.change.after.ingress
	some cidr in array.concat(
		object.get(rule, "cidr_blocks", []),
		object.get(rule, "ipv6_cidr_blocks", []),
	)
	cidr in anywhere
}

open_ingress contains {"address": r.address, "from": a.from_port, "to": a.to_port} if {
	some r in planned
	r.type == "aws_security_group_rule"
	a := r.change.after
	a.type == "ingress"
	some field in ["cidr_blocks", "ipv6_cidr_blocks"]
	some cidr in a[field]
	cidr in anywhere
}

open_ingress contains {"address": r.address, "from": object.get(a, "from_port", null), "to": object.get(a, "to_port", null)} if {
	some r in planned
	r.type == "aws_vpc_security_group_ingress_rule"
	a := r.change.after
	some field in ["cidr_ipv4", "cidr_ipv6"]
	a[field] in anywhere
}

deny contains msg if {
	some o in open_ingress
	not web_only(o.from, o.to)
	msg := sprintf("NETWORK-2 %s: ports %v to %v are open to the whole internet", [o.address, o.from, o.to])
}

# ---- least privilege -------------------------------------------------------------------------

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

inline_policies := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

deny contains msg if {
	some r in planned
	r.type in inline_policies
	some statement in as_list(json.unmarshal(r.change.after.policy).Statement)
	statement.Effect == "Allow"
	some action in as_list(statement.Action)
	endswith(action, "*")
	regex.match(`^(\*|[a-zA-Z0-9-]+:\*)$`, action)
	msg := sprintf("ACCESS-1 %s: allows every action (%q)", [r.address, action])
}

# A policy that names a resource created in the same plan is not known until apply.
# That is normal, so it is a warning: a person should read the policy in the source.
warn contains msg if {
	some r in planned
	r.type in inline_policies
	not r.change.after.policy
	msg := sprintf("ACCESS-1 %s: the policy text is not known until apply; read it in the source", [r.address])
}
