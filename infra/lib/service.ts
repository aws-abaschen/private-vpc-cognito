import { Duration, RemovalPolicy } from 'aws-cdk-lib'
import * as acm from 'aws-cdk-lib/aws-certificatemanager'
import * as ec2 from 'aws-cdk-lib/aws-ec2'
import { Platform } from 'aws-cdk-lib/aws-ecr-assets'
import * as ecs from 'aws-cdk-lib/aws-ecs'
import * as elbv2 from 'aws-cdk-lib/aws-elasticloadbalancingv2'
import * as logs from 'aws-cdk-lib/aws-logs'
import * as route53 from 'aws-cdk-lib/aws-route53'
import * as targets from 'aws-cdk-lib/aws-route53-targets'
import { Construct } from 'constructs'
import type { Auth } from './auth.js'
import type { Network } from './network.js'

export interface ServiceProps {
  network: Network
  auth: Auth
  onPremCidrs: string[]
  /** FQDN users type, e.g. app.internal.example.com. */
  appHostname: string
  /** Private hosted zone holding appHostname, e.g. internal.example.com. */
  zoneName: string
  /** ACM certificate for appHostname (public ACM cert or AWS Private CA). */
  certificateArn: string
  /** Path to the app's Dockerfile directory. */
  appDir: string
}

/** Internal HTTPS ALB in front of a Fargate service, both in isolated subnets. */
export class Service extends Construct {
  readonly alb: elbv2.ApplicationLoadBalancer
  readonly zone: route53.PrivateHostedZone

  constructor(scope: Construct, id: string, props: ServiceProps) {
    super(scope, id)
    const { network, auth } = props
    const vpc = network.vpc

    const albSg = new ec2.SecurityGroup(this, 'AlbSg', {
      vpc,
      description: 'Internal ALB: HTTPS from on premises',
      allowAllOutbound: false, // egress to the tasks only, added by addTargets
    })
    for (const cidr of props.onPremCidrs) {
      albSg.addIngressRule(ec2.Peer.ipv4(cidr), ec2.Port.tcp(443), 'HTTPS from on premises')
    }

    this.alb = new elbv2.ApplicationLoadBalancer(this, 'Alb', {
      vpc,
      internetFacing: false,
      vpcSubnets: network.appSubnets,
      securityGroup: albSg,
      dropInvalidHeaderFields: true,
    })

    const listener = this.alb.addListener('Https', {
      port: 443,
      protocol: elbv2.ApplicationProtocol.HTTPS,
      sslPolicy: elbv2.SslPolicy.RECOMMENDED_TLS,
      certificates: [acm.Certificate.fromCertificateArn(this, 'Cert', props.certificateArn)],
      open: false,
    })

    const taskSg = new ec2.SecurityGroup(this, 'TaskSg', {
      vpc,
      description: 'App tasks: reach AWS only through the endpoints',
      allowAllOutbound: false,
    })
    taskSg.addEgressRule(network.endpointSg, ec2.Port.tcp(443), 'Interface endpoints')
    taskSg.addEgressRule(ec2.Peer.prefixList(network.s3PrefixListId), ec2.Port.tcp(443), 'S3 gateway endpoint (ECR layers)')
    network.endpointSg.addIngressRule(taskSg, ec2.Port.tcp(443), 'From app tasks')

    const cluster = new ecs.Cluster(this, 'Cluster', {
      vpc,
      containerInsightsV2: ecs.ContainerInsights.DISABLED, // no standing monitoring on a showcase
    })

    const taskDef = new ecs.FargateTaskDefinition(this, 'Task', {
      cpu: 256,
      memoryLimitMiB: 512,
      runtimePlatform: { cpuArchitecture: ecs.CpuArchitecture.ARM64, operatingSystemFamily: ecs.OperatingSystemFamily.LINUX },
    })
    const logGroup = new logs.LogGroup(this, 'Logs', {
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: RemovalPolicy.DESTROY,
    })
    taskDef.addContainer('app', {
      image: ecs.ContainerImage.fromAsset(props.appDir, { platform: Platform.LINUX_ARM64 }),
      portMappings: [{ containerPort: 8080 }],
      readonlyRootFilesystem: true,
      environment: {
        COGNITO_CLIENT_ID: auth.client.userPoolClientId,
        AWS_REGION: auth.userPool.stack.region,
      },
      logging: ecs.LogDrivers.awsLogs({ streamPrefix: 'app', logGroup }),
    })

    const service = new ecs.FargateService(this, 'Service', {
      cluster,
      taskDefinition: taskDef,
      desiredCount: 2,
      assignPublicIp: false,
      vpcSubnets: network.appSubnets,
      securityGroups: [taskSg],
      circuitBreaker: { rollback: true },
      minHealthyPercent: 100,
    })

    listener.addTargets('App', {
      port: 8080,
      protocol: elbv2.ApplicationProtocol.HTTP,
      targets: [service],
      healthCheck: { path: '/healthz', healthyHttpCodes: '200', interval: Duration.seconds(15) },
      deregistrationDelay: Duration.seconds(10),
    })

    // Split horizon: the name resolves only inside the VPC and, through the
    // Resolver inbound endpoint, on premises.
    this.zone = new route53.PrivateHostedZone(this, 'Zone', { zoneName: props.zoneName, vpc })
    new route53.ARecord(this, 'AppRecord', {
      zone: this.zone,
      recordName: props.appHostname,
      target: route53.RecordTarget.fromAlias(new targets.LoadBalancerTarget(this.alb)),
    })
  }
}
