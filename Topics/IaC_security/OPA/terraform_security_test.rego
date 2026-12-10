package terraform.security

test_deny_s3_bpa_disabled {
    res := deny with input as {
        "resource_changes": [{
            "address": "aws_s3_bucket_public_access_block.bad",
            "type": "aws_s3_bucket_public_access_block",
            "change": {"after": {"block_public_acls": false}}
        }]
    }
    count(res) == 1
}

test_allow_s3_bpa_enabled {
    res := deny with input as {
        "resource_changes": [{
            "address": "aws_s3_bucket_public_access_block.good",
            "type": "aws_s3_bucket_public_access_block",
            "change": {"after": {"block_public_acls": true}}
        }]
    }
    count(res) == 0
}
