# Windows recipes in PowerShell 7: just win::<task> (or just win <task>)
set shell := ["pwsh", "-NoLogo", "-NoProfile", "-Command"]
set export

AWS_PROFILE := env_var_or_default("AWS_PROFILE", "admin")
stack := "PrivateVpcCognito"

# List recipes
default:
    @just --list win

# Install dependencies
install:
    cd app; go mod download
    cd infra; npm ci

# Run all tests and checks (Go, TypeScript, CDK assertions, cdk-nag via synth)
test:
    cd app; if (gofmt -l .) { gofmt -l .; exit 1 }; go vet ./...; if ($LASTEXITCODE) { exit 1 }; go test ./...; if ($LASTEXITCODE) { exit 1 }
    cd infra; npx tsc; if ($LASTEXITCODE) { exit 1 }; npm test; if ($LASTEXITCODE) { exit 1 }
    cd infra; npx cdk synth -q

# Run the app locally against a deployed user pool on http://localhost:8080
dev client_id:
    cd app; $env:COGNITO_CLIENT_ID = '{{client_id}}'; go run .

# Show infrastructure changes
diff:
    cd infra; npx cdk diff {{stack}}

# Deploy to AWS with $AWS_PROFILE (needs Docker for the arm64 image)
deploy:
    cd infra; npx cdk deploy {{stack}} --require-approval broadening

# Delete the stack
destroy:
    cd infra; npx cdk destroy {{stack}}

# Associate the VGW with a Direct Connect gateway and advertise the VPC CIDR to on premises
dx-associate dxgw_id:
    $vgw = aws cloudformation describe-stacks --stack-name {{stack}} --query "Stacks[0].Outputs[?OutputKey=='VirtualPrivateGatewayId'].OutputValue" --output text; $cidr = (Get-Content infra/cdk.json | ConvertFrom-Json).context.vpcCidr; aws directconnect create-direct-connect-gateway-association --direct-connect-gateway-id {{dxgw_id}} --gateway-id $vgw --add-allowed-prefixes-to-direct-connect-gateway "cidr=$cidr"

# Print the Resolver inbound endpoint IPs to forward the private zone to from on premises
resolver-ips:
    $id = aws cloudformation describe-stacks --stack-name {{stack}} --query "Stacks[0].Outputs[?OutputKey=='ResolverInboundEndpointId'].OutputValue" --output text; aws route53resolver list-resolver-endpoint-ip-addresses --resolver-endpoint-id $id --query "IpAddresses[].Ip" --output text

# Invite a user: Cognito emails a temporary password, replaced at first sign-in
add-user email:
    $pool = aws cloudformation describe-stacks --stack-name {{stack}} --query "Stacks[0].Outputs[?OutputKey=='UserPoolId'].OutputValue" --output text; aws cognito-idp admin-create-user --user-pool-id $pool --username {{email}} --user-attributes Name=email,Value={{email}} Name=email_verified,Value=true --desired-delivery-mediums EMAIL

# Print the stack outputs
outputs:
    aws cloudformation describe-stacks --stack-name {{stack}} --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table

# Remove build output
clean:
    if (Test-Path infra/cdk.out) { Remove-Item -Recurse -Force infra/cdk.out }
