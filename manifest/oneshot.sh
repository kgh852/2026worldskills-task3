#!/bin/bash
set -euo pipefail

REGION="ap-northeast-2"
CLUSTER_NAME="apdev-cluster"
PROJECT="apdev"
TAG="v1.0.0"
WORK_DIR="/tmp/apdev"
DB_PASSWORD="${DB_PASSWORD:?DB_PASSWORD is required}"

mkdir -p "$WORK_DIR"

echo "=================================================="
echo "    EKS Traffic Infra Deployment"
echo "=================================================="

echo "[1/8] Fetching infrastructure values from AWS..."

ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
ECR_BASE="${ACCOUNT_ID}.dkr.ecr.${REGION}.amazonaws.com"

PROXY_ENDPOINT=$(aws rds describe-db-proxies \
  --db-proxy-name "${PROJECT}-rds-proxy" \
  --region "$REGION" \
  --query 'DBProxies[0].Endpoint' --output text)

IMAGES_BUCKET=$(aws s3api list-buckets \
  --query "Buckets[?starts_with(Name, '${PROJECT}-images-')].Name | [0]" \
  --output text)

LOG_BUCKET=$(aws s3api list-buckets \
  --query "Buckets[?starts_with(Name, '${PROJECT}-cloud-bucket-')].Name | [0]" \
  --output text)

PRODUCT_SA_ROLE_ARN=$(aws iam get-role \
  --role-name "${PROJECT}-product-s3" \
  --query 'Role.Arn' --output text)

KARPENTER_NODE_ROLE=$(aws iam list-roles \
  --query "Roles[?starts_with(RoleName, 'Karpenter-${CLUSTER_NAME}-')].RoleName | [0]" \
  --output text)

KARPENTER_CONTROLLER_ROLE_ARN=$(aws iam list-roles \
  --query "Roles[?starts_with(RoleName, 'KarpenterController-')].Arn | [0]" \
  --output text)

LBC_ROLE_ARN=$(aws iam get-role \
  --role-name "${PROJECT}-lbc" \
  --query 'Role.Arn' --output text)

VPC_ID=$(aws ec2 describe-vpcs \
  --filters "Name=tag:Name,Values=${PROJECT}-vpc" \
  --region "$REGION" \
  --query 'Vpcs[0].VpcId' --output text)

echo "  Account ID:           $ACCOUNT_ID"
echo "  ECR base:             $ECR_BASE"
echo "  VPC ID:               $VPC_ID"
echo "  RDS Proxy:            $PROXY_ENDPOINT"
echo "  Images bucket:        $IMAGES_BUCKET"
echo "  Log bucket:           $LOG_BUCKET"
echo "  Product SA role:      $PRODUCT_SA_ROLE_ARN"
echo "  Karpenter node role:  $KARPENTER_NODE_ROLE"
echo "  Karpenter ctrl role:  $KARPENTER_CONTROLLER_ROLE_ARN"
echo "  LBC role:             $LBC_ROLE_ARN"

echo "  Downloading bootstrap files from s3://${LOG_BUCKET}/bootstrap ..."
aws s3 sync "s3://${LOG_BUCKET}/bootstrap" "$WORK_DIR" --quiet
ls -la "$WORK_DIR"

echo "[2/8] Updating kubeconfig..."
aws eks update-kubeconfig --region "$REGION" --name "$CLUSTER_NAME"
kubectl get nodes

echo "[3/8] Installing Helm charts..."

if ! command -v helm >/dev/null 2>&1; then
  echo "  Installing helm..."
  curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
fi

aws eks create-pod-identity-association \
  --cluster-name "${CLUSTER_NAME}" \
  --namespace karpenter \
  --service-account karpenter \
  --role-arn "${KARPENTER_CONTROLLER_ROLE_ARN}" \
  --region "${REGION}" 2>/dev/null || echo "  pod-identity-association already exists"

aws ecr-public get-login-password --region us-east-1 | \
  helm registry login --username AWS --password-stdin public.ecr.aws

helm upgrade --install karpenter oci://public.ecr.aws/karpenter/karpenter \
  --version 1.4.0 \
  --namespace karpenter --create-namespace \
  --set "settings.clusterName=${CLUSTER_NAME}" \
  --set "replicas=1" \
  --set "controller.resources.requests.cpu=300m" \
  --set "controller.resources.requests.memory=512Mi" \
  --set "controller.resources.limits.cpu=500m" \
  --set "controller.resources.limits.memory=512Mi" \
  --wait

helm repo add eks https://aws.github.io/eks-charts >/dev/null 2>&1 || true
helm repo update eks
helm upgrade --install aws-load-balancer-controller eks/aws-load-balancer-controller \
  --version 1.11.0 \
  --namespace kube-system \
  --set "clusterName=${CLUSTER_NAME}" \
  --set "serviceAccount.create=true" \
  --set "serviceAccount.name=aws-load-balancer-controller" \
  --set "serviceAccount.annotations.eks\.amazonaws\.com/role-arn=${LBC_ROLE_ARN}" \
  --set "region=${REGION}" \
  --set "vpcId=${VPC_ID}" \
  --wait

helm repo add metrics-server https://kubernetes-sigs.github.io/metrics-server/ >/dev/null 2>&1 || true
helm repo update metrics-server
helm upgrade --install metrics-server metrics-server/metrics-server \
  --version 3.12.2 \
  --namespace kube-system \
  --wait

if [ "${SKIP_BUILD:-0}" = "1" ]; then
  echo "[4/8] SKIP_BUILD=1 → 빌드/푸시 단계 건너뜀 (이미지가 ECR에 이미 있다고 가정)"
else
  echo "[4/8] Building & pushing Docker images..."
  echo "  (Dockerfile은 로컬에서 미리 빌드한 Linux 바이너리를 패키징만 함)"

  for svc in user product stress; do
    if [ ! -f "${WORK_DIR}/app/${svc}/${svc}" ]; then
      echo "  ERROR: ${WORK_DIR}/app/${svc}/${svc} 바이너리가 없음."
      echo "  로컬에서 'cd app && bash build.sh' 실행 후 S3에 sync 다시 하세요."
      exit 1
    fi
  done

  aws ecr get-login-password --region "$REGION" | \
    docker login --username AWS --password-stdin "$ECR_BASE"

  for svc in user product stress; do
    echo "  Building $svc..."
    docker build --platform linux/amd64 \
      -t "${ECR_BASE}/${svc}:${TAG}" \
      "${WORK_DIR}/app/${svc}/"
    docker push "${ECR_BASE}/${svc}:${TAG}"
    docker rmi "${ECR_BASE}/${svc}:${TAG}" >/dev/null 2>&1 || true
    docker builder prune -af >/dev/null 2>&1 || true
    echo "  Pushed ${svc} ✓"
  done
fi

echo "[5/8] Applying Kubernetes manifests..."

cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: Namespace
metadata:
  name: apdev
  labels:
    elbv2.k8s.aws/pod-readiness-gate-inject: enabled
EOF

cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: ServiceAccount
metadata:
  name: product-sa
  namespace: apdev
  annotations:
    eks.amazonaws.com/role-arn: ${PRODUCT_SA_ROLE_ARN}
EOF

cat <<EOF | kubectl apply -f -
apiVersion: karpenter.sh/v1
kind: NodePool
metadata:
  name: default
spec:
  template:
    spec:
      nodeClassRef:
        group: karpenter.k8s.aws
        kind: EC2NodeClass
        name: default
      requirements:
      - key: karpenter.sh/capacity-type
        operator: In
        values: ["on-demand"]
      - key: node.kubernetes.io/instance-type
        operator: In
        values: ["t3.medium"]
      - key: kubernetes.io/arch
        operator: In
        values: ["amd64"]
      - key: kubernetes.io/os
        operator: In
        values: ["linux"]
  limits:
    cpu: "40"
    memory: 80Gi
  disruption:
    consolidationPolicy: WhenEmptyOrUnderutilized
    consolidateAfter: 10s
    budgets:
    - nodes: "100%"
---
apiVersion: karpenter.k8s.aws/v1
kind: EC2NodeClass
metadata:
  name: default
spec:
  amiSelectorTerms:
  - alias: bottlerocket@latest
  role: "${KARPENTER_NODE_ROLE}"
  subnetSelectorTerms:
  - tags:
      karpenter.sh/discovery: "${CLUSTER_NAME}"
  securityGroupSelectorTerms:
  - tags:
      karpenter.sh/discovery: "${CLUSTER_NAME}"
  tags:
    Name: ${PROJECT}-karpenter-node
    Project: ${PROJECT}
EOF

cat <<EOF | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: user
  namespace: apdev
spec:
  replicas: 1
  selector:
    matchLabels:
      app: user
  template:
    metadata:
      labels:
        app: user
    spec:
      containers:
      - name: user
        image: ${ECR_BASE}/user:${TAG}
        ports:
        - containerPort: 8080
        resources:
          requests:
            cpu: 200m
            memory: 256Mi
        env:
        - name: MYSQL_USER
          value: "admin"
        - name: MYSQL_PASSWORD
          value: "${DB_PASSWORD}"
        - name: MYSQL_HOST
          value: "${PROXY_ENDPOINT}"
        - name: MYSQL_PORT
          value: "3306"
        - name: MYSQL_DBNAME
          value: "dev"
        livenessProbe:
          httpGet:
            path: /healthcheck
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 10
          failureThreshold: 3
        readinessProbe:
          httpGet:
            path: /healthcheck
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 5
          failureThreshold: 3
      terminationGracePeriodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: user-svc
  namespace: apdev
spec:
  selector:
    app: user
  ports:
  - port: 80
    targetPort: 8080
  type: ClusterIP
EOF

cat <<EOF | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: product
  namespace: apdev
spec:
  replicas: 1
  selector:
    matchLabels:
      app: product
  template:
    metadata:
      labels:
        app: product
    spec:
      serviceAccountName: product-sa
      containers:
      - name: product
        image: ${ECR_BASE}/product:${TAG}
        ports:
        - containerPort: 8080
        resources:
          requests:
            cpu: 200m
            memory: 256Mi
        env:
        - name: MYSQL_USER
          value: "admin"
        - name: MYSQL_PASSWORD
          value: "${DB_PASSWORD}"
        - name: MYSQL_HOST
          value: "${PROXY_ENDPOINT}"
        - name: MYSQL_PORT
          value: "3306"
        - name: MYSQL_DBNAME
          value: "dev"
        - name: S3_BUCKET
          value: "${IMAGES_BUCKET}"
        - name: AWS_REGION
          value: "${REGION}"
        livenessProbe:
          httpGet:
            path: /healthcheck
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 10
          failureThreshold: 3
        readinessProbe:
          httpGet:
            path: /healthcheck
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 5
          failureThreshold: 3
      terminationGracePeriodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: product-svc
  namespace: apdev
spec:
  selector:
    app: product
  ports:
  - port: 80
    targetPort: 8080
  type: ClusterIP
EOF

cat <<EOF | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: stress
  namespace: apdev
spec:
  replicas: 1
  selector:
    matchLabels:
      app: stress
  template:
    metadata:
      labels:
        app: stress
    spec:
      containers:
      - name: stress
        image: ${ECR_BASE}/stress:${TAG}
        ports:
        - containerPort: 8080
        resources:
          requests:
            cpu: 550m
            memory: 512Mi
        livenessProbe:
          httpGet:
            path: /healthcheck
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 10
          failureThreshold: 3
        readinessProbe:
          httpGet:
            path: /healthcheck
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 5
          failureThreshold: 3
      terminationGracePeriodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: stress-svc
  namespace: apdev
spec:
  selector:
    app: stress
  ports:
  - port: 80
    targetPort: 8080
  type: ClusterIP
EOF

cat <<EOF | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: apdev-ingress
  namespace: apdev
  annotations:
    kubernetes.io/ingress.class: alb
    alb.ingress.kubernetes.io/scheme: internet-facing
    alb.ingress.kubernetes.io/target-type: ip
    alb.ingress.kubernetes.io/load-balancer-name: apdev-alb
    alb.ingress.kubernetes.io/healthcheck-path: /healthcheck
    alb.ingress.kubernetes.io/healthcheck-interval-seconds: "5"
    alb.ingress.kubernetes.io/healthcheck-timeout-seconds: "3"
    alb.ingress.kubernetes.io/healthy-threshold-count: "2"
    alb.ingress.kubernetes.io/unhealthy-threshold-count: "2"
    alb.ingress.kubernetes.io/deregistration-delay.timeout-seconds: "5"
    alb.ingress.kubernetes.io/load-balancer-attributes: >
      routing.http2.enabled=true,
      idle_timeout.timeout_seconds=60,
      access_logs.s3.enabled=true,
      access_logs.s3.bucket=${LOG_BUCKET},
      access_logs.s3.prefix=alb-logs
spec:
  rules:
  - http:
      paths:
      - path: /v1/user
        pathType: Prefix
        backend:
          service:
            name: user-svc
            port:
              number: 80
      - path: /v1/product
        pathType: Prefix
        backend:
          service:
            name: product-svc
            port:
              number: 80
      - path: /v1/stress
        pathType: Prefix
        backend:
          service:
            name: stress-svc
            port:
              number: 80
EOF

echo "  Waiting for deployments..."
kubectl rollout status deployment/user    -n apdev --timeout=180s
kubectl rollout status deployment/product -n apdev --timeout=180s
kubectl rollout status deployment/stress  -n apdev --timeout=180s

cat <<EOF | kubectl apply -f -
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: user-hpa
  namespace: apdev
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: user
  minReplicas: 1
  maxReplicas: 10
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 80
  behavior:
    scaleUp:
      stabilizationWindowSeconds: 0
      policies:
      - type: Pods
        value: 3
        periodSeconds: 3
    scaleDown:
      stabilizationWindowSeconds: 0
      policies:
      - type: Pods
        value: 3
        periodSeconds: 3
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: product-hpa
  namespace: apdev
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: product
  minReplicas: 1
  maxReplicas: 10
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 80
  behavior:
    scaleUp:
      stabilizationWindowSeconds: 0
      policies:
      - type: Pods
        value: 3
        periodSeconds: 3
    scaleDown:
      stabilizationWindowSeconds: 0
      policies:
      - type: Pods
        value: 3
        periodSeconds: 3
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: stress-hpa
  namespace: apdev
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: stress
  minReplicas: 1
  maxReplicas: 10
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 85
  behavior:
    scaleUp:
      stabilizationWindowSeconds: 0
      policies:
      - type: Pods
        value: 3
        periodSeconds: 3
    scaleDown:
      stabilizationWindowSeconds: 0
      policies:
      - type: Pods
        value: 3
        periodSeconds: 3
EOF

echo "[6/8] Waiting for ALB DNS..."
ALB_DNS=""
for i in $(seq 1 30); do
  ALB_DNS=$(kubectl get ingress apdev-ingress -n apdev \
    -o jsonpath='{.status.loadBalancer.ingress[0].hostname}' 2>/dev/null || true)
  [ -n "$ALB_DNS" ] && break
  echo "  Waiting... ($i/30)"
  sleep 10
done
echo "  ALB DNS: $ALB_DNS"

echo "  Wiring ALB SG -> EKS cluster SG ingress (port 8080)..."
ALB_NAME=$(aws elbv2 describe-load-balancers --region "$REGION" \
  --query "LoadBalancers[?DNSName=='${ALB_DNS}'].LoadBalancerArn | [0]" --output text)
if [ -n "$ALB_NAME" ] && [ "$ALB_NAME" != "None" ]; then
  ALB_SG=$(aws elbv2 describe-load-balancers --load-balancer-arns "$ALB_NAME" \
    --region "$REGION" --query 'LoadBalancers[0].SecurityGroups[0]' --output text)
  EKS_CLUSTER_SG=$(aws eks describe-cluster --name "$CLUSTER_NAME" \
    --region "$REGION" --query 'cluster.resourcesVpcConfig.clusterSecurityGroupId' --output text)
  aws ec2 authorize-security-group-ingress \
    --group-id "$EKS_CLUSTER_SG" \
    --protocol tcp --port 8080 \
    --source-group "$ALB_SG" \
    --region "$REGION" >/dev/null 2>&1 \
    && echo "  SG rule added: ${ALB_SG} -> ${EKS_CLUSTER_SG}:8080" \
    || echo "  SG rule already exists or failed (often already present)"
fi

echo "[7/8] Initializing RDS..."
mysql -h "$PROXY_ENDPOINT" -u admin -p"$DB_PASSWORD" dev < "${WORK_DIR}/sql/init.sql"

if [ -f "${WORK_DIR}/sql/load_user.dump" ]; then
  echo "  Loading user dump..."
  mysql -h "$PROXY_ENDPOINT" -u admin -p"$DB_PASSWORD" --max_allowed_packet=64M \
    dev < "${WORK_DIR}/sql/load_user.dump"
fi

echo "[8/8] Patching CloudFront alb-origin..."
CF_DIST_ID=$(aws cloudfront list-distributions --region us-east-1 \
  --query "DistributionList.Items[?Origins.Items[?Id=='alb-origin']].Id | [0]" \
  --output text 2>/dev/null)

if [ -z "$CF_DIST_ID" ] || [ "$CF_DIST_ID" = "None" ]; then
  echo "  ERROR: alb-origin을 가진 CloudFront distribution을 못 찾음."
  exit 1
fi
echo "  CloudFront distribution: $CF_DIST_ID"

aws cloudfront get-distribution-config --id "$CF_DIST_ID" > /tmp/cf-full.json
ETAG=$(jq -r .ETag /tmp/cf-full.json)
CURRENT_ALB_ORIGIN=$(jq -r '.DistributionConfig.Origins.Items[] | select(.Id=="alb-origin") | .DomainName' /tmp/cf-full.json)
echo "  Current alb-origin: $CURRENT_ALB_ORIGIN"
echo "  New alb-origin:     $ALB_DNS"

if [ "$CURRENT_ALB_ORIGIN" = "$ALB_DNS" ]; then
  echo "  Already up-to-date. Skip."
else
  jq --arg new "$ALB_DNS" '
    .DistributionConfig.Origins.Items |= map(
      if .Id == "alb-origin" then .DomainName = $new else . end
    ) | .DistributionConfig
  ' /tmp/cf-full.json > /tmp/cf-dist.json

  aws cloudfront update-distribution \
    --id "$CF_DIST_ID" \
    --if-match "$ETAG" \
    --distribution-config "file:///tmp/cf-dist.json" > /dev/null
  echo "  CloudFront origin updated. (propagation 5~10min)"
fi

CF_DOMAIN=$(aws cloudfront get-distribution --id "$CF_DIST_ID" \
  --query 'Distribution.DomainName' --output text)
echo ""
echo "=================================================="
echo "  Deployment Complete"
echo ""
echo "  ALB DNS:        $ALB_DNS"
echo "  CloudFront DNS: $CF_DOMAIN"
echo "  (CF origin 전파 5~10분 후 https://$CF_DOMAIN/ 가용)"
echo "=================================================="
