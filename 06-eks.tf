module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.31"

  cluster_name    = local.eks_cluster_name
  cluster_version = "1.35"

  vpc_id                   = aws_vpc.this.id
  subnet_ids               = [for subnet in local.eks_node_subnets : aws_subnet.this[subnet.key].id]
  control_plane_subnet_ids = [for subnet in local.eks_controlplane_subnets : aws_subnet.this[subnet.key].id]

  cluster_endpoint_public_access  = true
  cluster_endpoint_private_access = true

  cluster_security_group_additional_rules = {
    vpc_internal_https = {
      description = "VPC internal access to EKS API (for VPC CloudShell)"
      protocol    = "tcp"
      from_port   = 443
      to_port     = 443
      type        = "ingress"
      cidr_blocks = ["10.0.0.0/16"]
    }
  }

  cluster_addons = {
    coredns                = { most_recent = true }
    kube-proxy             = { most_recent = true }
    vpc-cni                = { most_recent = true }
    eks-pod-identity-agent = { most_recent = true }
  }

  eks_managed_node_groups = {
    system = {
      name           = "${var.project_name}-bootstrap"
      instance_types = ["t3.medium"]
      ami_type       = "BOTTLEROCKET_x86_64"
      min_size       = 1
      max_size       = 1
      desired_size   = 1
      subnet_ids     = [for subnet in local.eks_node_subnets : aws_subnet.this[subnet.key].id]

      iam_role_additional_policies = {
        CloudWatchAgentServerPolicy = "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy"
      }
    }
  }

  enable_cluster_creator_admin_permissions = true

  node_security_group_tags = {
    "karpenter.sh/discovery" = local.eks_cluster_name
  }

  tags = {
    "karpenter.sh/discovery" = local.eks_cluster_name
  }
}
