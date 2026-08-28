"""AgentCore Observability demo stack.

Built across tasks:
  Task 4 - VPC, SQS (+ DLQ), S3, VPC endpoints, tagging      (this file)
  Task 5 - CloudWatch Transaction Search + X-Ray enablement
  Task 6 - Producer Lambda (ADOT)
  Task 7 - ECS Fargate worker (ADOT, forced trace continuity)
  Task 8 - Bedrock AgentCore runtime (Strands)

The agent summarizes CVE impact for an engineering-leadership audience.
"""
from aws_cdk import (
    CfnOutput,
    Duration,
    RemovalPolicy,
    Stack,
    aws_bedrockagentcore as agentcore,
    aws_dynamodb as dynamodb,
    aws_ec2 as ec2,
    aws_ecr_assets as ecr_assets,
    aws_ecs as ecs,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_s3 as s3,
    aws_sqs as sqs,
    aws_xray as xray,
)
from constructs import Construct

# ADOT (AWS Distro for OpenTelemetry) managed Lambda layer.
#   Account 901920570463 publishes the ADOT layers in every commercial region.
#   Layer version ARN: .../layer:aws-otel-python-<arch>-ver-<v>:<layer-version-num>
# Verified in us-east-1 (2026-08): the 1-32-0 release is layer
# version 3. VERIFY/BUMP the release string and the trailing version number for
# your region; the two move together per publish.
ADOT_PYTHON_LAYER_ARCH = "amd64"
ADOT_PYTHON_LAYER_VERSION = "1-32-0"
ADOT_PYTHON_LAYER_SEQ = "3"
ADOT_LAYER_ACCOUNT = "901920570463"


class AgentCoreObservabilityStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ------------------------------------------------------------------
        # Networking (R4). Private isolated subnets + VPC endpoints instead of
        # a NAT gateway keeps the demo cheap while letting the Fargate worker
        # reach SQS, S3, Bedrock, CloudWatch, X-Ray, and ECR privately.
        # ------------------------------------------------------------------
        self.vpc = ec2.Vpc(
            self,
            "Vpc",
            max_azs=2,
            nat_gateways=0,
            subnet_configuration=[
                ec2.SubnetConfiguration(
                    name="private-isolated",
                    subnet_type=ec2.SubnetType.PRIVATE_ISOLATED,
                    cidr_mask=24,
                )
            ],
        )

        # S3 reached via a (free) gateway endpoint.
        self.vpc.add_gateway_endpoint(
            "S3GatewayEndpoint",
            service=ec2.GatewayVpcEndpointAwsService.S3,
        )

        # DynamoDB reached via a (free) gateway endpoint so the isolated worker
        # can read the CVE table without a NAT gateway.
        self.vpc.add_gateway_endpoint(
            "DynamoDbGatewayEndpoint",
            service=ec2.GatewayVpcEndpointAwsService.DYNAMODB,
        )

        # Interface endpoints for the private API calls the worker/agent make.
        # bedrock-agentcore uses a custom-named service; the others are built in.
        interface_endpoints = {
            "SqsEndpoint": ec2.InterfaceVpcEndpointAwsService.SQS,
            "EcrApiEndpoint": ec2.InterfaceVpcEndpointAwsService.ECR,
            "EcrDkrEndpoint": ec2.InterfaceVpcEndpointAwsService.ECR_DOCKER,
            "CloudWatchLogsEndpoint": ec2.InterfaceVpcEndpointAwsService.CLOUDWATCH_LOGS,
            "CloudWatchMonitoringEndpoint": ec2.InterfaceVpcEndpointAwsService.CLOUDWATCH_MONITORING,
            "XRayEndpoint": ec2.InterfaceVpcEndpointAwsService.XRAY,
            "BedrockRuntimeEndpoint": ec2.InterfaceVpcEndpointAwsService.BEDROCK_RUNTIME,
        }
        for logical_id, service in interface_endpoints.items():
            self.vpc.add_interface_endpoint(
                logical_id,
                service=service,
                private_dns_enabled=True,
            )

        # The bedrock-agentcore DATA plane (InvokeAgentRuntime) has no built-in
        # CDK enum; add it by service name so the isolated worker can reach it.
        self.vpc.add_interface_endpoint(
            "BedrockAgentCoreEndpoint",
            service=ec2.InterfaceVpcEndpointService(
                f"com.amazonaws.{self.region}.bedrock-agentcore", 443
            ),
            private_dns_enabled=True,
        )

        # ------------------------------------------------------------------
        # SQS: work queue + dead-letter queue (R6/R7 carry the trace context).
        # ------------------------------------------------------------------
        self.dlq = sqs.Queue(
            self,
            "WorkDlq",
            retention_period=Duration.days(14),
            enforce_ssl=True,
        )

        self.work_queue = sqs.Queue(
            self,
            "WorkQueue",
            visibility_timeout=Duration.seconds(120),
            retention_period=Duration.days(4),
            enforce_ssl=True,
            dead_letter_queue=sqs.DeadLetterQueue(
                max_receive_count=5,
                queue=self.dlq,
            ),
        )

        # ------------------------------------------------------------------
        # S3 results bucket (R8: encrypted, public access blocked).
        # RemovalPolicy.DESTROY + auto_delete keeps teardown clean for a demo.
        # ------------------------------------------------------------------
        self.results_bucket = s3.Bucket(
            self,
            "ResultsBucket",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            versioned=False,
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
        )

        # ------------------------------------------------------------------
        # DynamoDB CVE table. The worker enriches each incoming CVE id with the
        # context stored here (CVSS score/severity/vector + description). Seeded
        # on demand by the CVE seeder Lambda (see _create_cve_seeder). On-demand
        # billing + DESTROY keeps the demo cheap and teardown clean.
        # ------------------------------------------------------------------
        self.cve_table = dynamodb.Table(
            self,
            "CveTable",
            partition_key=dynamodb.Attribute(
                name="cve_id", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )

        # ------------------------------------------------------------------
        # Observability enablement (Task 5). CloudWatch Transaction Search puts
        # all X-Ray span ingestion into the cost-effective CloudWatch Logs
        # collection mode and lands spans in the `aws/spans` log group, which is
        # what stitches Lambda + ECS + AgentCore + S3 spans into one trace and
        # feeds the GenAI Observability dashboard.
        #
        # This uses the native L1 resources (verified against the AWS docs), so
        # no AwsCustomResource is needed:
        #   - AWS::Logs::ResourcePolicy  grants xray.amazonaws.com PutLogEvents
        #     on aws/spans (+ the Application Signals data log group).
        #   - AWS::XRay::TransactionSearchConfig enables Transaction Search.
        #
        # IMPORTANT one-time account caveat (documented in README): Transaction
        # Search MUST be disabled in the account before enabling it via
        # CloudFormation/CDK, otherwise the stack create fails. It is an
        # account-wide setting, not per-stack.
        self._enable_transaction_search()
        self._create_producer_lambda()
        self._create_cve_seeder()
        self._create_agent_runtime()
        self._create_worker_service()
        self._create_outputs()

    def _enable_transaction_search(self) -> None:
        # Transaction Search is an ACCOUNT-WIDE singleton, not a per-stack resource.
        # Two consequences shape this method:
        #   1. Create conflict: if the account already has it enabled (console or
        #      another stack), creating AWS::XRay::TransactionSearchConfig fails,
        #      because CloudFormation will not adopt a resource it does not own.
        #      Deploy with `-c enable_transaction_search=false` in that case.
        #   2. Delete hazard: destroying this stack must NOT disable the setting
        #      for the whole account. We set a RETAIN deletion policy below so
        #      `cdk destroy` leaves Transaction Search on for everyone else.
        # For fully hands-off idempotency (adopt-if-exists + leave-on-delete),
        # replace this with an AwsCustomResource upsert; see README.
        if str(self.node.try_get_context("enable_transaction_search")).lower() == "false":
            self.transaction_search_config = None
            return

        span_log_group_arn = (
            f"arn:{self.partition}:logs:{self.region}:{self.account}:log-group:aws/spans:*"
        )
        app_signals_log_group_arn = (
            f"arn:{self.partition}:logs:{self.region}:{self.account}"
            ":log-group:/aws/application-signals/data:*"
        )
        source_arn = f"arn:{self.partition}:xray:{self.region}:{self.account}:*"

        policy_document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "TransactionSearchXRayAccess",
                    "Effect": "Allow",
                    "Principal": {"Service": "xray.amazonaws.com"},
                    "Action": "logs:PutLogEvents",
                    "Resource": [span_log_group_arn, app_signals_log_group_arn],
                    "Condition": {
                        "ArnLike": {"aws:SourceArn": source_arn},
                        "StringEquals": {"aws:SourceAccount": self.account},
                    },
                }
            ],
        }

        resource_policy = logs.CfnResourcePolicy(
            self,
            "TransactionSearchAccess",
            policy_name="TransactionSearchAccess",
            policy_document=Stack.of(self).to_json_string(policy_document),
        )

        # Index a modest percentage for the demo to keep cost low; raise later
        # if you need more spans indexed for search.
        transaction_search = xray.CfnTransactionSearchConfig(
            self,
            "TransactionSearchConfig",
            indexing_percentage=10,
        )
        # The resource policy must exist before Transaction Search turns on.
        transaction_search.node.add_dependency(resource_policy)

        # RETAIN on delete: `cdk destroy` must not disable this account-wide
        # setting (that would break other stacks/teams using Transaction Search).
        # We keep the enablement in place; disable it deliberately in the console
        # if you truly want it off.
        transaction_search.apply_removal_policy(RemovalPolicy.RETAIN)
        resource_policy.apply_removal_policy(RemovalPolicy.RETAIN)

        self.transaction_search_config = transaction_search

    def _create_producer_lambda(self) -> None:
        adot_layer = lambda_.LayerVersion.from_layer_version_arn(
            self,
            "AdotPythonLayer",
            f"arn:{self.partition}:lambda:{self.region}:{ADOT_LAYER_ACCOUNT}"
            f":layer:aws-otel-python-{ADOT_PYTHON_LAYER_ARCH}"
            f"-ver-{ADOT_PYTHON_LAYER_VERSION}:{ADOT_PYTHON_LAYER_SEQ}",
        )

        self.producer_fn = lambda_.Function(
            self,
            "ProducerFunction",
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.X86_64,
            handler="handler.handler",
            code=lambda_.Code.from_asset("services/producer"),
            timeout=Duration.seconds(30),
            memory_size=256,
            # X-Ray active tracing so the Lambda segment lands in the same trace.
            tracing=lambda_.Tracing.ACTIVE,
            layers=[adot_layer],
            environment={
                "QUEUE_URL": self.work_queue.queue_url,
                # In-process ADOT auto-instrumentation entrypoint (R2).
                "AWS_LAMBDA_EXEC_WRAPPER": "/opt/otel-instrument",
                # Include the W3C tracecontext propagator so an actual
                # `traceparent` is injected into the SQS message attributes
                # (default ADOT-on-Lambda uses only the X-Ray propagator).
                "OTEL_PROPAGATORS": "tracecontext,baggage,xray",
                "OTEL_SERVICE_NAME": "producer-lambda",
            },
        )

        # Least privilege (R8): the producer may only send to the work queue.
        self.work_queue.grant_send_messages(self.producer_fn)

    def _create_cve_seeder(self) -> None:
        # Run-on-demand batch job. Lives OUTSIDE the VPC so it has internet
        # egress to the NVD API; writes to the CVE table. Not auto-invoked on
        # deploy: run scripts/seed_cve_table.sh when you want to (re)seed.
        self.cve_seeder_fn = lambda_.Function(
            self,
            "CveSeederFunction",
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.X86_64,
            handler="handler.handler",
            code=lambda_.Code.from_asset("services/cve_seeder"),
            timeout=Duration.minutes(3),
            memory_size=256,
            environment={"CVE_TABLE_NAME": self.cve_table.table_name},
        )
        # Least privilege (R8): the seeder may only write the CVE table.
        self.cve_table.grant_write_data(self.cve_seeder_fn)

    def _agent_image_uri(self) -> str:
        # Default: build the agent image from services/agent (requires Docker;
        # AgentCore's default architecture is ARM64). For synth/test without a
        # running Docker daemon, `-c skip_image_build=true` returns a placeholder
        # ECR URI so CfnRuntime (which requires a container URI) still synths.
        if self.node.try_get_context("skip_image_build"):
            self._agent_asset = None
            return (
                f"{self.account}.dkr.ecr.{self.region}.amazonaws.com"
                "/agentcore-observability-agent:latest"
            )
        asset = ecr_assets.DockerImageAsset(
            self,
            "AgentImage",
            directory="services/agent",
            platform=ecr_assets.Platform.LINUX_ARM64,
        )
        self._agent_asset = asset
        return asset.image_uri

    def _create_agent_runtime(self) -> None:
        # Execution role assumed by the AgentCore service (R8: least privilege).
        agent_role = iam.Role(
            self,
            "AgentRuntimeRole",
            assumed_by=iam.ServicePrincipal("bedrock-agentcore.amazonaws.com"),
        )
        # Write results to the bucket only.
        self.results_bucket.grant_put(agent_role)
        # Invoke Bedrock foundation models for the agentic step. Strands defaults
        # to a GLOBAL cross-region inference profile (e.g.
        # global.anthropic.claude-sonnet-4-6), whose underlying model ARNs span
        # multiple regions and use a region-less foundation-model ARN
        # (arn:aws:bedrock:::foundation-model/...). Region-scoped resources do not
        # match, so scope by action (invoke only) across bedrock resources.
        agent_role.add_to_policy(
            iam.PolicyStatement(
                actions=[
                    "bedrock:InvokeModel",
                    "bedrock:InvokeModelWithResponseStream",
                ],
                resources=["*"],
            )
        )
        # Emit spans/logs for built-in observability (Transaction Search / X-Ray).
        agent_role.add_to_policy(
            iam.PolicyStatement(
                actions=[
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "xray:PutTraceSegments",
                    "xray:PutSpans",
                    "cloudwatch:PutMetricData",
                ],
                resources=["*"],
            )
        )

        # AgentCore validates it can PULL the container image using this role at
        # create time, so the role needs ECR pull (GetAuthorizationToken +
        # BatchGetImage + GetDownloadUrlForLayer + BatchCheckLayerAvailability).
        container_uri = self._agent_image_uri()
        if self._agent_asset is not None:
            self._agent_asset.repository.grant_pull(agent_role)

        runtime = agentcore.CfnRuntime(
            self,
            "AgentRuntime",
            agent_runtime_name="agentcore_observability_agent",
            agent_runtime_artifact=agentcore.CfnRuntime.AgentRuntimeArtifactProperty(
                container_configuration=agentcore.CfnRuntime.ContainerConfigurationProperty(
                    container_uri=container_uri,
                )
            ),
            # PUBLIC lets AgentCore manage networking for the demo. Verify allowed
            # values against current docs if you switch to VPC mode.
            network_configuration=agentcore.CfnRuntime.NetworkConfigurationProperty(
                network_mode="PUBLIC",
            ),
            protocol_configuration="HTTP",
            role_arn=agent_role.role_arn,
            environment_variables={
                "RESULTS_BUCKET": self.results_bucket.bucket_name,
                "AGENT_OBSERVABILITY_ENABLED": "true",
                "OTEL_PROPAGATORS": "tracecontext,baggage,xray",
                "OTEL_SERVICE_NAME": "agentcore-agent",
            },
        )

        self.agent_runtime = runtime
        self.agent_runtime_role = agent_role
        # AgentCore validates the ECR pull using the execution role AT CREATE
        # time. The role's inline policy (ECR pull, added via grant_pull) is a
        # separate resource that the runtime does not implicitly depend on (it
        # only references role_arn). Without this explicit dependency the runtime
        # can be created before the policy is attached -> ECR AccessDenied.
        # Depending on the role node includes its DefaultPolicy child.
        runtime.node.add_dependency(agent_role)
        # Ref returns the runtime ARN (per the CloudFormation return values).
        self.agent_runtime_arn = runtime.attr_agent_runtime_arn

    def _create_outputs(self) -> None:
        CfnOutput(self, "ProducerFunctionName", value=self.producer_fn.function_name)
        CfnOutput(self, "WorkQueueUrl", value=self.work_queue.queue_url)
        CfnOutput(self, "ResultsBucketName", value=self.results_bucket.bucket_name)
        CfnOutput(self, "AgentRuntimeArn", value=self.agent_runtime_arn)
        CfnOutput(self, "CveTableName", value=self.cve_table.table_name)
        CfnOutput(self, "CveSeederFunctionName", value=self.cve_seeder_fn.function_name)

    def _worker_image(self) -> ecs.ContainerImage:
        # Build the worker image for the ECS TASK's architecture (ARM64/Graviton),
        # NOT the build host's architecture. Pinning platform=LINUX_ARM64 makes the
        # image arch independent of the Mac you build on. Requires an emulation-
        # capable builder (podman/buildx) if the host is not arm64.
        # For synth/test without a running container engine, pass
        # `-c skip_image_build=true` to swap in a placeholder base image.
        if self.node.try_get_context("skip_image_build"):
            return ecs.ContainerImage.from_registry(
                "public.ecr.aws/docker/library/python:3.13-slim"
            )
        return ecs.ContainerImage.from_asset(
            "services/worker",
            platform=ecr_assets.Platform.LINUX_ARM64,
        )

    def _collector_image(self) -> ecs.ContainerImage:
        # The ADOT Collector image lives on PUBLIC ECR, which the isolated (no-NAT)
        # subnets cannot reach. Re-host it as a CDK asset (pushed to private ECR)
        # so the task pulls it via the existing ECR interface endpoints. For
        # synth/test without a container engine, fall back to the public ref.
        if self.node.try_get_context("skip_image_build"):
            return ecs.ContainerImage.from_registry(
                "public.ecr.aws/aws-observability/aws-otel-collector:latest"
            )
        return ecs.ContainerImage.from_asset(
            "services/adot_collector",
            platform=ecr_assets.Platform.LINUX_ARM64,
        )

    def _create_worker_service(self) -> None:
        cluster = ecs.Cluster(self, "WorkerCluster", vpc=self.vpc)

        log_group = logs.LogGroup(
            self,
            "WorkerLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        task_def = ecs.FargateTaskDefinition(
            self,
            "WorkerTaskDef",
            cpu=256,
            memory_limit_mib=512,
            # Run on Graviton (ARM64). This MUST match the worker image platform
            # (LINUX_ARM64) so the task's arch is explicit and not tied to the
            # build host's arch.
            runtime_platform=ecs.RuntimePlatform(
                cpu_architecture=ecs.CpuArchitecture.ARM64,
                operating_system_family=ecs.OperatingSystemFamily.LINUX,
            ),
        )

        worker_container = task_def.add_container(
            "WorkerContainer",
            image=self._worker_image(),
            logging=ecs.LogDriver.aws_logs(
                stream_prefix="worker", log_group=log_group
            ),
            environment={
                "QUEUE_URL": self.work_queue.queue_url,
                "AGENT_RUNTIME_ARN": self.agent_runtime_arn,
                "CVE_TABLE_NAME": self.cve_table.table_name,
                "OTEL_SERVICE_NAME": "ecs-worker",
                "OTEL_PROPAGATORS": "tracecontext,baggage,xray",
                # Export OTLP to the ADOT Collector sidecar (below), which relays
                # traces to X-Ray / Transaction Search. Traces only; the demo
                # does not need metrics, and exporting them just adds noise.
                "OTEL_EXPORTER_OTLP_ENDPOINT": "http://localhost:4318",
                "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
                "OTEL_METRICS_EXPORTER": "none",
                "OTEL_LOGS_EXPORTER": "none",
            },
        )

        # ADOT Collector sidecar. Standard ECS pattern to get OTel spans to X-Ray
        # (the "no collector" rule applies to the AgentCore runtime's built-in
        # observability, not to a standalone ECS service). Uses the AWS-provided
        # default config (OTLP receiver -> awsxray + awsemf exporters).
        collector = task_def.add_container(
            "AdotCollector",
            image=self._collector_image(),
            command=["--config=/etc/ecs/custom-config.yaml"],
            logging=ecs.LogDriver.aws_logs(
                stream_prefix="adot-collector", log_group=log_group
            ),
        )
        # Start the collector before the worker so early spans have a target.
        worker_container.add_container_dependencies(
            ecs.ContainerDependency(
                container=collector,
                condition=ecs.ContainerDependencyCondition.START,
            )
        )

        service = ecs.FargateService(
            self,
            "WorkerService",
            cluster=cluster,
            task_definition=task_def,
            desired_count=1,
            # Private isolated subnets; egress via VPC endpoints (no NAT).
            vpc_subnets=ec2.SubnetSelection(
                subnet_type=ec2.SubnetType.PRIVATE_ISOLATED
            ),
        )

        # Least privilege (R8): receive/delete on the work queue only.
        self.work_queue.grant_consume_messages(task_def.task_role)

        # Least privilege (R8): read-only on the CVE table for enrichment.
        self.cve_table.grant_read_data(task_def.task_role)

        # Least privilege (R8): invoke the AgentCore runtime only.
        task_def.task_role.add_to_principal_policy(
            iam.PolicyStatement(
                actions=["bedrock-agentcore:InvokeAgentRuntime"],
                resources=[self.agent_runtime_arn, f"{self.agent_runtime_arn}/*"],
            )
        )

        # The ADOT Collector sidecar (running under the task role) needs to write
        # traces to X-Ray and metrics/logs to CloudWatch. Use the AWS managed
        # policies for the standard collector permission set.
        for managed in ("AWSXRayDaemonWriteAccess", "CloudWatchAgentServerPolicy"):
            task_def.task_role.add_managed_policy(
                iam.ManagedPolicy.from_aws_managed_policy_name(managed)
            )

        self.worker_cluster = cluster
        self.worker_task_def = task_def
        self.worker_service = service
