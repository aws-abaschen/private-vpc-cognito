import { type Stack, Validations } from 'aws-cdk-lib'

/** Every cdk-nag finding this showcase accepts, each with its reason. */
const accepted: { id: string; reason: string }[] = [
  { id: 'AwsSolutions-VPC7', reason: 'No flow logs on a showcase: no standing monitoring cost. Enable them for real workloads.' },
  { id: 'AwsSolutions-ELB2', reason: 'No ALB access logs on a showcase (they need an S3 bucket and are billed).' },
  { id: 'AwsSolutions-ECS4', reason: 'Container Insights is off on purpose: no standing monitoring cost.' },
  { id: 'AwsSolutions-COG2', reason: 'MFA needs a challenge flow the demo app does not implement. Add SOFTWARE_TOKEN_MFA for real use.' },
  { id: 'AwsSolutions-COG3', reason: 'Advanced security (Plus plan) is out of scope; the pool uses the Essentials plan.' },
  { id: 'AwsSolutions-COG8', reason: 'Essentials plan on purpose; Plus threat protection is out of scope for the showcase.' },
  {
    id: 'AwsSolutions-IAM4[Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole]',
    reason: 'CDK-managed custom resource Lambdas (S3 prefix list lookup, default SG restriction) only write their own logs.',
  },
  { id: 'AwsSolutions-IAM5[Resource::*]', reason: 'ec2:DescribeManagedPrefixLists does not support resource-level permissions.' },
  { id: 'AwsSolutions-ECS2', reason: 'The only variables are the app client ID and Region, which are not secrets.' },
  { id: 'AwsSolutions-L1', reason: 'The runtime of CDK-managed custom resource Lambdas is chosen by aws-cdk-lib.' },
]

export function acknowledgeNag(stack: Stack): void {
  for (const a of accepted) Validations.of(stack).acknowledge(a)
}
