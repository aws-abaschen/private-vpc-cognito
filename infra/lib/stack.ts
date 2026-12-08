import { CfnOutput, Stack, type StackProps } from 'aws-cdk-lib'
import { Construct } from 'constructs'
import { Auth } from './auth.js'
import { Network } from './network.js'
import { Service } from './service.js'

export interface PrivateVpcCognitoProps extends StackProps {
  vpcCidr: string
  onPremCidrs: string[]
  amazonSideAsn: number
  appHostname: string
  zoneName: string
  certificateArn: string
  appDir: string
}

export class PrivateVpcCognitoStack extends Stack {
  constructor(scope: Construct, id: string, props: PrivateVpcCognitoProps) {
    super(scope, id, props)

    if (!props.appHostname.endsWith(`.${props.zoneName}`)) {
      throw new Error(`appHostname ${props.appHostname} must be inside zoneName ${props.zoneName}`)
    }

    const network = new Network(this, 'Network', props)
    const auth = new Auth(this, 'Auth')
    const service = new Service(this, 'Service', { ...props, network, auth })

    new CfnOutput(this, 'AppUrl', { value: `https://${props.appHostname}/` })
    new CfnOutput(this, 'VpcId', { value: network.vpc.vpcId })
    new CfnOutput(this, 'VirtualPrivateGatewayId', {
      value: network.vpc.vpnGatewayId!,
      description: 'Associate with your Direct Connect gateway: just dx-associate <dxgw-id>',
    })
    new CfnOutput(this, 'ResolverInboundEndpointId', {
      value: network.resolverInbound.attrResolverEndpointId,
      description: 'Forward the zone to its IPs from on premises: just resolver-ips',
    })
    new CfnOutput(this, 'UserPoolId', { value: auth.userPool.userPoolId })
    new CfnOutput(this, 'UserPoolClientId', { value: auth.client.userPoolClientId })
    new CfnOutput(this, 'PrivateHostedZoneId', { value: service.zone.hostedZoneId })
  }
}
