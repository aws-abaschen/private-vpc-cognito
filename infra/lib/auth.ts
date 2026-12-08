import { Duration, RemovalPolicy } from 'aws-cdk-lib'
import * as cognito from 'aws-cdk-lib/aws-cognito'
import { Construct } from 'constructs'

/**
 * A user pool reached only through the cognito-idp interface endpoint.
 *
 * It deliberately has NO domain. Managed login, the hosted UI and the OAuth 2.0
 * endpoints live on the user pool domain, which AWS PrivateLink does not serve,
 * and once a pool has a domain, user pool API requests through an interface
 * endpoint fail too. So: no domain, no OAuth, and the app signs users in with
 * InitiateAuth.
 */
export class Auth extends Construct {
  readonly userPool: cognito.UserPool
  readonly client: cognito.UserPoolClient

  constructor(scope: Construct, id: string) {
    super(scope, id)

    this.userPool = new cognito.UserPool(this, 'UserPool', {
      selfSignUpEnabled: false, // users are invited: `just add-user`
      signInAliases: { email: true },
      standardAttributes: { email: { required: true, mutable: false } },
      passwordPolicy: {
        minLength: 12,
        requireDigits: true,
        requireLowercase: true,
        requireUppercase: true,
        requireSymbols: true,
        tempPasswordValidity: Duration.days(3),
      },
      accountRecovery: cognito.AccountRecovery.NONE,
      featurePlan: cognito.FeaturePlan.ESSENTIALS,
      deletionProtection: false,
      removalPolicy: RemovalPolicy.DESTROY, // showcase: tear down cleanly
    })

    this.client = this.userPool.addClient('App', {
      // A server-side client without a secret: the password never reaches the
      // browser's JavaScript, and SECRET_HASH would add nothing in this setup.
      generateSecret: false,
      authFlows: { userPassword: true },
      // CDK enables OAuth flows with an example.com callback by default. There
      // is no domain to serve them, so switch OAuth off entirely.
      disableOAuth: true,
      preventUserExistenceErrors: true,
      enableTokenRevocation: true,
      accessTokenValidity: Duration.minutes(15),
      idTokenValidity: Duration.minutes(15),
      refreshTokenValidity: Duration.hours(12),
    })
  }
}
