# private-vpc-cognito

A VPC with **private subnets only** (no internet gateway, no NAT), reached from on premises over
**AWS Direct Connect**. An **internal ALB** fronts a Fargate app whose users sign in against an
**Amazon Cognito user pool**. Every AWS API call goes through an **interface VPC endpoint** (ECR,
CloudWatch Logs, Cognito, plus STS for workloads that assume roles), and ECR image layers through the
free S3 **gateway** endpoint.

Article: [Cognito sign-in in a VPC with no way out](https://dev.baschen.is/posts/private-vpc-cognito/).

> **Status: synthesized and tested offline, not deployed.** `just test` runs the Go tests, the CDK
> assertions and [cdk-nag](https://github.com/cdklabs/cdk-nag) (AWS Solutions) on every push.
> There is no Direct Connect link to deploy it against, so nothing here has served traffic.

## Why the ALB does not authenticate

The obvious design puts an `authenticate-cognito` action on the ALB listener. That cannot be
private:

- The ALB calls the user pool **domain**'s token and userinfo endpoints itself. The ELB docs say an
  internal ALB needs a NAT gateway to reach them.
- The Cognito interface endpoint (`com.amazonaws.<region>.cognito-idp`) serves user pool **API
  actions** only. Managed login, the hosted UI and the OAuth 2.0 endpoints on the domain are not
  served over PrivateLink.
- Worse, a user pool that **has** a domain is incompatible with PrivateLink: its API requests through
  the endpoint fail too.

So this repository takes the other road: the user pool has **no domain and no OAuth**, and the app
signs users in itself with `InitiateAuth` through the endpoint. Nothing leaves the VPC except to on
premises.

```mermaid
flowchart LR
  subgraph onprem[On premises]
    browser[Browser]
    dns[Corporate DNS]
  end
  subgraph vpc["VPC 10.20.0.0/22 — isolated subnets only"]
    rin[Resolver inbound endpoint]
    alb[Internal ALB :443]
    app[Fargate tasks, arm64]
    subgraph eps[Interface endpoints, private DNS]
      cog[cognito-idp]
      ecr[ecr.api / ecr.dkr]
      logs[logs]
      sts[sts]
    end
    s3gw[S3 gateway endpoint]
  end
  browser -- "DX → VGW" --> alb --> app
  dns -- "forward internal.example.com" --> rin
  app -- InitiateAuth / GetUser --> cog
  app -. image pull .-> ecr
  app -. layers .-> s3gw
  app -. stdout .-> logs
```

## What is in the stack

| Piece | Detail |
| --- | --- |
| VPC | Two AZs, `app` and `endpoints` isolated subnets. No IGW, NAT, EIP or `AWS::EC2::Route` at all. A virtual private gateway propagates on-premises routes (BGP over Direct Connect) into every route table. |
| Interface endpoints | `ecr.api`, `ecr.dkr`, `logs`, `cognito-idp`, `sts`, private DNS on, one security group allowing 443 from the VPC. |
| S3 gateway endpoint | For ECR image layers, with a policy that only allows `prod-<region>-starport-layer-bucket`. |
| Route 53 | Private hosted zone (`internal.example.com`) with the app's alias, and a Resolver **inbound** endpoint so on-premises DNS can forward the zone into the VPC. |
| Cognito | User pool without a domain, invitation only, Essentials plan. One app client: no secret, `USER_PASSWORD_AUTH` and refresh only, OAuth disabled, token revocation on, 15-minute access tokens. |
| ALB | Internal, HTTPS only (`ELBSecurityPolicy-TLS13-1-2-2021-06`), drops invalid headers, ingress from the on-premises CIDRs only, egress to the tasks only. |
| App | Go on Fargate (arm64, read-only root, distroless, non-root). Egress only to the endpoint security group and the S3 prefix list. The ALB talks to it over HTTP on 8080 inside the VPC; use an HTTPS target group if your policy requires TLS to the task. |

No security group in the stack allows egress to `0.0.0.0/0`; a test checks it.

## The app

[`app/`](app/) is a small Go server:

- `POST /login` calls `InitiateAuth` (`USER_PASSWORD_AUTH`). Invited users get the
  `NEW_PASSWORD_REQUIRED` challenge and choose a password (`RespondToAuthChallenge`).
- Tokens go into `__Host-` cookies: `HttpOnly`, `Secure`, `SameSite=Strict`.
- Every page validates the access token with `GetUser` through the endpoint, so a revoked token is
  refused by Cognito itself. Answers are cached for one minute per token. An expired access token is
  renewed once with `REFRESH_TOKEN_AUTH`.
- `POST /logout` calls `GlobalSignOut`, which revokes the user's refresh tokens everywhere.
- Cross-origin form posts are refused (login CSRF), and pages carry a strict CSP.

None of these calls needs AWS credentials: Cognito authorizes them by app client ID or token. The
task role has no permissions.

What you give up without a domain: managed login, federation (SAML, OIDC, social), and the OAuth
flows. MFA is possible (`SOFTWARE_TOKEN_MFA` challenges), but the demo app does not implement it.

## Deploy

Requirements: Node 24, Go, Docker (the image is built for arm64), the AWS CLI and `just`.

1. Set the context in [`infra/cdk.json`](infra/cdk.json):
   - `vpcCidr`: must not overlap anything advertised from on premises.
   - `onPremCidrs`: client ranges allowed to reach the ALB and the Resolver endpoint.
   - `amazonSideAsn`: BGP ASN of the virtual private gateway.
   - `zoneName`, `appHostname`: the private zone and the name users type.
   - `certificateArn`: an ACM certificate for `appHostname`. Either a public ACM certificate (the
     domain must be validated in a public zone; the private zone shadows it inside the VPC) or one
     from AWS Private CA trusted by your clients.
2. `just install`, `just test`, `just deploy` (`just win::<task>` in PowerShell).
3. `just dx-associate <direct-connect-gateway-id>` associates the VGW with your Direct Connect
   gateway and advertises the VPC CIDR.
4. `just resolver-ips` and forward `zoneName` to those two IPs from your on-premises resolvers.
5. `just add-user someone@example.com`. Cognito emails a temporary password.

`just destroy` removes everything.

### Rough cost (eu-west-1, before traffic)

| Item | Per month |
| --- | --- |
| 5 interface endpoints × 2 AZs | ~$80 |
| Resolver inbound endpoint (2 ENIs) | ~$183 |
| Internal ALB | ~$18 + LCUs |
| 2 Fargate tasks (0.25 vCPU, 0.5 GB, arm64) | ~$15 |
| Direct Connect port and data transfer | yours |

Check the [VPC](https://aws.amazon.com/privatelink/pricing/), [Route 53](https://aws.amazon.com/route53/pricing/)
and [ELB](https://aws.amazon.com/elasticloadbalancing/pricing/) pricing pages. The Resolver endpoint
is the big line: share one per Region across VPCs if you already have it.

## Layout

```text
app/       Go web app, Dockerfile, tests with a fake Cognito
infra/     CDK (TypeScript): lib/network.ts, lib/auth.ts, lib/service.ts, test/stack.test.ts
justfile   bash recipes; win.just for PowerShell
```
