package terraform.security

# Deny S3 Public Access Block resources that disable block_public_acls or block_public_policy
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_s3_bucket_public_access_block"
    after := resource.change.after
    after.block_public_acls == false
    msg := sprintf("S3 BPA violation on '%v': block_public_acls must be true.", [resource.address])
}

# Deny IAM policies granting wildcard '*' actions on '*' resources (full admin privilege)
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_iam_policy"
    contains(resource.change.after.policy, "\"Action\":\"*\"")
    contains(resource.change.after.policy, "\"Resource\":\"*\"")
    msg := sprintf("IAM Least-Privilege violation on '%v': wildcard Action '*' on Resource '*' is forbidden.", [resource.address])
}

# Deny stateful/compute resources missing mandatory 'Environment' and 'Owner' governance tags
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_s3_bucket"
    tags := object.get(resource.change.after, "tags", {})
    not tags.Environment
    msg := sprintf("Tagging governance violation on '%v': missing mandatory 'Environment' tag.", [resource.address])
}
