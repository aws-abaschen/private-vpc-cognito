import { Stack } from 'aws-cdk-lib'
import * as ec2 from 'aws-cdk-lib/aws-ec2'
import * as iam from 'aws-cdk-lib/aws-iam'
import * as route53resolver from 'aws-cdk-lib/aws-route53resolver'
import * as cr from 'aws-cdk-lib/custom-resources'
import { Construct } from 'constructs'

export interface NetworkProps {
  /** VPC CIDR. Must not overlap anything advertised from on premises. */
  vpcCidr: string
  /** On-premises ranges allowed to reach the app and the Resolver inbound endpoint. */
  onPremCidrs: string[]
  /** BGP ASN of the Amazon side of the virtual private gateway. */
  amazonSideAsn: number
}

/**
 * A VPC with isolated subnets only: no internet gateway, no NAT gateway. The
 * only way out is the virtual private gateway, which is associated with a
 * Direct Connect gateway after deploy (see `just dx-associate`). AWS APIs are
 * reached through interface endpoints with private DNS, and S3 (ECR image
 * layers) through a gateway endpoint.
 */
export class Network extends Construct {
  readonly vpc: ec2.Vpc
  readonly appSubnets: ec2.SubnetSelection = { subnetGroupName: 'app' }
  readonly endpointSubnets: ec2.SubnetSelection = { subnetGroupName: 'endpoints' }
  /** Attached to every interface endpoint: 443 from the VPC only. */
  readonly endpointSg: ec2.SecurityGroup
  /** Regional S3 prefix list, for task egress to the gateway endpoint. */
  readonly s3PrefixListId: string
  readonly resolverInbound: route53resolver.CfnResolverEndpoint

  constructor(scope: Construct, id: string, props: NetworkProps) {
    super(scope, id)
    const region = Stack.of(this).region

    this.vpc = new ec2.Vpc(this, 'Vpc', {
      ipAddresses: ec2.IpAddresses.cidr(props.vpcCidr),
      maxAzs: 2,
      natGateways: 0,
      subnetConfiguration: [
        { name: 'app', subnetType: ec2.SubnetType.PRIVATE_ISOLATED, cidrMask: 25 },
        { name: 'endpoints', subnetType: ec2.SubnetType.PRIVATE_ISOLATED, cidrMask: 27 },
      ],
      // Routes learned from on premises over Direct Connect (BGP) are propagated
      // into every route table. Nothing else leaves the VPC.
      vpnGateway: true,
      vpnGatewayAsn: props.amazonSideAsn,
      vpnRoutePropagation: [{ subnetType: ec2.SubnetType.PRIVATE_ISOLATED }],
      restrictDefaultSecurityGroup: true,
    })

    this.endpointSg = new ec2.SecurityGroup(this, 'EndpointSg', {
      vpc: this.vpc,
      description: 'Interface endpoints: HTTPS from the VPC',
      allowAllOutbound: false,
    })
    this.endpointSg.addIngressRule(ec2.Peer.ipv4(props.vpcCidr), ec2.Port.tcp(443), 'HTTPS from the VPC')

    // Everything the workload calls. Private DNS makes the public service names
    // resolve to these ENIs, so SDKs need no endpoint override.
    const services: Record<string, ec2.InterfaceVpcEndpointAwsService> = {
      EcrApi: ec2.InterfaceVpcEndpointAwsService.ECR, // image manifest, auth token
      EcrDkr: ec2.InterfaceVpcEndpointAwsService.ECR_DOCKER, // image pull
      Logs: ec2.InterfaceVpcEndpointAwsService.CLOUDWATCH_LOGS, // awslogs driver
      // User pool API actions (InitiateAuth, GetUser, ...). Works only because
      // the user pool has no domain: see auth.ts.
      CognitoIdp: ec2.InterfaceVpcEndpointAwsService.COGNITO_IDP,
      Sts: ec2.InterfaceVpcEndpointAwsService.STS,
    }
    for (const [name, service] of Object.entries(services)) {
      this.vpc.addInterfaceEndpoint(name, {
        service,
        privateDnsEnabled: true,
        subnets: this.endpointSubnets,
        securityGroups: [this.endpointSg],
        open: false,
      })
    }

    // ECR stores image layers in S3. The gateway endpoint is free and its policy
    // allows only the ECR layer bucket of this Region.
    this.vpc.addGatewayEndpoint('S3', {
      service: ec2.GatewayVpcEndpointAwsService.S3,
      subnets: [this.appSubnets],
    }).addToPolicy(new iam.PolicyStatement({
      principals: [new iam.AnyPrincipal()],
      actions: ['s3:GetObject'],
      resources: [`arn:aws:s3:::prod-${region}-starport-layer-bucket/*`],
    }))

    // The S3 prefix list ID differs per Region. Look it up at deploy time, so
    // synth needs no AWS credentials.
    const lookup = new cr.AwsCustomResource(this, 'S3PrefixList', {
      onUpdate: {
        service: 'EC2',
        action: 'describeManagedPrefixLists',
        parameters: { Filters: [{ Name: 'prefix-list-name', Values: [`com.amazonaws.${region}.s3`] }] },
        physicalResourceId: cr.PhysicalResourceId.of(`s3-prefix-list-${region}`),
        outputPaths: ['PrefixLists.0.PrefixListId'],
      },
      policy: cr.AwsCustomResourcePolicy.fromSdkCalls({ resources: cr.AwsCustomResourcePolicy.ANY_RESOURCE }),
      installLatestAwsSdk: false,
    })
    this.s3PrefixListId = lookup.getResponseField('PrefixLists.0.PrefixListId')

    // On-premises resolvers forward the app's zone to these two IPs.
    const resolverSg = new ec2.SecurityGroup(this, 'ResolverInboundSg', {
      vpc: this.vpc,
      description: 'Route 53 Resolver inbound endpoint: DNS from on premises',
      allowAllOutbound: false,
    })
    for (const cidr of props.onPremCidrs) {
      resolverSg.addIngressRule(ec2.Peer.ipv4(cidr), ec2.Port.tcp(53), 'DNS/TCP from on premises')
      resolverSg.addIngressRule(ec2.Peer.ipv4(cidr), ec2.Port.udp(53), 'DNS/UDP from on premises')
    }
    this.resolverInbound = new route53resolver.CfnResolverEndpoint(this, 'ResolverInbound', {
      direction: 'INBOUND',
      name: `${Stack.of(this).stackName}-inbound`,
      securityGroupIds: [resolverSg.securityGroupId],
      ipAddresses: this.vpc.selectSubnets(this.endpointSubnets).subnetIds.map((subnetId) => ({ subnetId })),
    })
  }
}
