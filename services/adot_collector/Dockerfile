# Re-host the ADOT Collector image into the account's private ECR, with a custom
# config that filters out SQS poll spans.
#
# The isolated (no-NAT) subnets cannot reach public.ecr.aws, so pulling the
# collector directly from public ECR times out. Building it as a CDK asset
# pushes it to the private CDK assets ECR repo, which the ECS task pulls via the
# existing ECR interface endpoints.
FROM public.ecr.aws/aws-observability/aws-otel-collector:latest
COPY config.yaml /etc/ecs/custom-config.yaml
