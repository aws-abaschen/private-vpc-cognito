import { App, Tags, Validations } from 'aws-cdk-lib'
import { AwsSolutionsChecks } from 'cdk-nag'
import { fileURLToPath } from 'node:url'
import { PrivateVpcCognitoStack } from '../lib/stack.js'
import { acknowledgeNag } from '../lib/nag.js'

const app = new App()
const ctx = <T>(k: string): T => {
  const v = app.node.tryGetContext(k) as T | undefined
  if (v === undefined || v === '') throw new Error(`missing context value ${k} (see cdk.json)`)
  return v
}

const stack = new PrivateVpcCognitoStack(app, 'PrivateVpcCognito', {
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: ctx<string>('region') },
  description: 'Private-only VPC reached over Direct Connect: internal ALB, Fargate app, Cognito sign-in over PrivateLink',
  vpcCidr: ctx('vpcCidr'),
  onPremCidrs: ctx('onPremCidrs'),
  amazonSideAsn: ctx('amazonSideAsn'),
  appHostname: ctx('appHostname'),
  zoneName: ctx('zoneName'),
  certificateArn: ctx('certificateArn'),
  appDir: fileURLToPath(new URL('../../app', import.meta.url)),
})

Validations.of(app).addPlugins(new AwsSolutionsChecks(app, { verbose: true }))
acknowledgeNag(stack)

Tags.of(app).add('project', 'private-vpc-cognito')
Tags.of(app).add('repo', 'aws-abaschen/private-vpc-cognito')
