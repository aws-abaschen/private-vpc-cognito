import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { App } from 'aws-cdk-lib'
import { Match, Template } from 'aws-cdk-lib/assertions'
import { PrivateVpcCognitoStack, type PrivateVpcCognitoProps } from '../lib/stack.js'

const base: PrivateVpcCognitoProps = {
  env: { account: '111111111111', region: 'eu-west-1' },
  vpcCidr: '10.20.0.0/22',
  onPremCidrs: ['10.0.0.0/16', '192.168.10.0/24'],
  amazonSideAsn: 64512,
  zoneName: 'internal.example.com',
  appHostname: 'app.internal.example.com',
  certificateArn: 'arn:aws:acm:eu-west-1:111111111111:certificate/00000000-0000-0000-0000-000000000000',
  appDir: fileURLToPath(new URL('../../app', import.meta.url)),
}

const template = Template.fromStack(new PrivateVpcCognitoStack(new App(), 'T', base))
const resources = (type: string) => Object.values(template.findResources(type)) as { Properties: Record<string, any> }[]

test('the VPC has no path to the internet of its own', () => {
  template.resourceCountIs('AWS::EC2::InternetGateway', 0)
  template.resourceCountIs('AWS::EC2::NatGateway', 0)
  template.resourceCountIs('AWS::EC2::EIP', 0)
  template.resourceCountIs('AWS::EC2::EgressOnlyInternetGateway', 0)
  for (const s of resources('AWS::EC2::Subnet')) assert.equal(s.Properties.MapPublicIpOnLaunch, false)
  // The only routes are the VPC-local one and the S3 gateway endpoint; on-prem
  // routes arrive by propagation from the virtual private gateway.
  template.resourceCountIs('AWS::EC2::Route', 0)
})

test('on-premises routes are propagated from the virtual private gateway', () => {
  template.hasResourceProperties('AWS::EC2::VPNGateway', { Type: 'ipsec.1', AmazonSideAsn: 64512 })
  template.resourceCountIs('AWS::EC2::VPCGatewayAttachment', 1)
  const prop = resources('AWS::EC2::VPNGatewayRoutePropagation')
  assert.equal(prop.length, 1)
  assert.equal(prop[0].Properties.RouteTableIds.length, 4) // 2 AZs x (app, endpoints)
})

test('AWS APIs are reached through interface endpoints with private DNS', () => {
  const eps = resources('AWS::EC2::VPCEndpoint')
  const iface = eps.filter((e) => e.Properties.VpcEndpointType === 'Interface')
  const names = iface.map((e) => JSON.stringify(e.Properties.ServiceName)).sort()
  for (const svc of ['cognito-idp', 'ecr.api', 'ecr.dkr', 'logs', 'sts']) {
    assert.ok(names.some((n) => n.includes(`.${svc}`)), `missing ${svc} endpoint`)
  }
  for (const e of iface) assert.equal(e.Properties.PrivateDnsEnabled, true)
  const gw = eps.filter((e) => e.Properties.VpcEndpointType === 'Gateway')
  assert.equal(gw.length, 1)
  assert.match(JSON.stringify(gw[0].Properties.PolicyDocument), /prod-eu-west-1-starport-layer-bucket/)
})

test('no security group allows egress to the internet', () => {
  for (const sg of resources('AWS::EC2::SecurityGroup')) {
    for (const rule of sg.Properties.SecurityGroupEgress ?? []) {
      assert.notEqual(rule.CidrIp, '0.0.0.0/0', JSON.stringify(rule))
      assert.notEqual(rule.CidrIpv6, '::/0', JSON.stringify(rule))
    }
  }
  for (const rule of resources('AWS::EC2::SecurityGroupEgress')) {
    assert.notEqual(rule.Properties.CidrIp, '0.0.0.0/0', JSON.stringify(rule.Properties))
  }
})

test('the ALB is internal, HTTPS only, reachable from on premises only', () => {
  template.hasResourceProperties('AWS::ElasticLoadBalancingV2::LoadBalancer', {
    Scheme: 'internal',
    LoadBalancerAttributes: Match.arrayWith([{ Key: 'routing.http.drop_invalid_header_fields.enabled', Value: 'true' }]),
  })
  const listeners = resources('AWS::ElasticLoadBalancingV2::Listener')
  assert.equal(listeners.length, 1)
  assert.equal(listeners[0].Properties.Protocol, 'HTTPS')
  assert.equal(listeners[0].Properties.Port, 443)
  template.hasResourceProperties('AWS::EC2::SecurityGroup', {
    GroupDescription: 'Internal ALB: HTTPS from on premises',
    SecurityGroupIngress: [
      Match.objectLike({ CidrIp: '10.0.0.0/16', FromPort: 443 }),
      Match.objectLike({ CidrIp: '192.168.10.0/24', FromPort: 443 }),
    ],
  })
})

test('the user pool has no domain and the client no OAuth, so PrivateLink works', () => {
  template.resourceCountIs('AWS::Cognito::UserPoolDomain', 0)
  const [client] = resources('AWS::Cognito::UserPoolClient')
  assert.equal(client.Properties.AllowedOAuthFlows, undefined)
  assert.equal(client.Properties.CallbackURLs, undefined)
  assert.equal(client.Properties.GenerateSecret, false)
  assert.deepEqual(client.Properties.ExplicitAuthFlows, ['ALLOW_USER_PASSWORD_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'])
  template.hasResourceProperties('AWS::Cognito::UserPool', {
    AdminCreateUserConfig: { AllowAdminCreateUserOnly: true },
  })
})

test('tasks run without public IPs in the app subnets', () => {
  template.hasResourceProperties('AWS::ECS::Service', {
    LaunchType: 'FARGATE',
    NetworkConfiguration: { AwsvpcConfiguration: Match.objectLike({ AssignPublicIp: 'DISABLED' }) },
  })
  template.hasResourceProperties('AWS::ECS::TaskDefinition', {
    RuntimePlatform: { CpuArchitecture: 'ARM64' },
    ContainerDefinitions: [Match.objectLike({ ReadonlyRootFilesystem: true })],
  })
})

test('on premises resolves the private zone through the Resolver inbound endpoint', () => {
  template.hasResourceProperties('AWS::Route53Resolver::ResolverEndpoint', { Direction: 'INBOUND' })
  template.hasResourceProperties('AWS::Route53::HostedZone', {
    Name: 'internal.example.com.',
    VPCs: Match.anyValue(),
  })
  template.hasResourceProperties('AWS::Route53::RecordSet', { Name: 'app.internal.example.com.', Type: 'A' })
})

test('the app hostname must sit in the private zone', () => {
  assert.throws(
    () => new PrivateVpcCognitoStack(new App(), 'Bad', { ...base, appHostname: 'app.elsewhere.example' }),
    /must be inside zoneName/,
  )
})
