"""Tests for the CDK foundation (Task 4).

Verifies R4 (VPC + resources), R5 (both tags on VPC/SQS/S3), and R8
(S3 encryption + block public access) against the synthesized template.
"""
import aws_cdk as cdk
from aws_cdk import Tags
from aws_cdk.assertions import Template, Match

from agentcore_observability.stack import AgentCoreObservabilityStack

PROJECT_TAG = {"Key": "project", "Value": "agentcore-observability"}
COST_TAG = {"Key": "cost", "Value": "demo-observability-adot"}


def _synth_template() -> Template:
    app = cdk.App()
    stack = AgentCoreObservabilityStack(app, "TestStack")
    # Mirror app.py: tags are applied app-wide.
    Tags.of(app).add("project", "agentcore-observability")
    Tags.of(app).add("cost", "demo-observability-adot")
    return Template.from_stack(stack)


def _assert_both_tags(template: Template, resource_type: str) -> None:
    # Tag order in the synthesized template is not guaranteed (CDK sorts them),
    # so check membership order-independently by inspecting each resource.
    resources = template.find_resources(resource_type)
    assert resources, f"No {resource_type} found in template"
    for logical_id, resource in resources.items():
        tags = resource.get("Properties", {}).get("Tags", [])
        assert PROJECT_TAG in tags, f"{resource_type} {logical_id} missing project tag: {tags}"
        assert COST_TAG in tags, f"{resource_type} {logical_id} missing cost tag: {tags}"


def test_vpc_has_both_tags():
    _assert_both_tags(_synth_template(), "AWS::EC2::VPC")


def test_sqs_queue_has_both_tags():
    _assert_both_tags(_synth_template(), "AWS::SQS::Queue")


def test_s3_bucket_has_both_tags():
    _assert_both_tags(_synth_template(), "AWS::S3::Bucket")


def test_single_stack_has_expected_foundation_resources():
    template = _synth_template()
    template.resource_count_is("AWS::EC2::VPC", 1)
    # work queue + DLQ
    template.resource_count_is("AWS::SQS::Queue", 2)
    template.resource_count_is("AWS::S3::Bucket", 1)


def test_s3_bucket_is_encrypted_and_blocks_public_access():
    template = _synth_template()
    template.has_resource_properties(
        "AWS::S3::Bucket",
        {
            "BucketEncryption": Match.object_like(
                {
                    "ServerSideEncryptionConfiguration": Match.array_with(
                        [
                            Match.object_like(
                                {
                                    "ServerSideEncryptionByDefault": {
                                        "SSEAlgorithm": "AES256"
                                    }
                                }
                            )
                        ]
                    )
                }
            ),
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            },
        },
    )


def test_vpc_has_no_nat_gateway():
    # Cost control: NAT gateways must not be created (endpoints instead).
    _synth_template().resource_count_is("AWS::EC2::NatGateway", 0)


def test_cve_table_present_and_tagged():
    template = _synth_template()
    template.resource_count_is("AWS::DynamoDB::Table", 1)
    _assert_both_tags(template, "AWS::DynamoDB::Table")
    template.has_resource_properties(
        "AWS::DynamoDB::Table",
        {"BillingMode": "PAY_PER_REQUEST"},
    )


def test_dynamodb_gateway_endpoint_present():
    template = _synth_template()
    endpoints = template.find_resources("AWS::EC2::VPCEndpoint")
    assert "dynamodb" in str(endpoints).lower()
