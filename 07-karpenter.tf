module "karpenter" {
  source  = "terraform-aws-modules/eks/aws//modules/karpenter"
  version = "~> 20.31"

  cluster_name = module.eks.cluster_name

  enable_v1_permissions   = true
  enable_pod_identity     = true
  enable_spot_termination = false

  node_iam_role_additional_policies = {
    AmazonSSMManagedInstanceCore = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    CloudWatchAgentServerPolicy  = "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy"
  }

  tags = { Project = var.project_name }
}

output "karpenter_node_role_name" { value = module.karpenter.node_iam_role_name }
output "karpenter_controller_role_arn" { value = module.karpenter.iam_role_arn }
