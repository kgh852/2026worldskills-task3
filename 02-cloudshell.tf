resource "aws_iam_role" "cloudshell" {
  name = "${var.project_name}-cloudshell-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "cloudshell.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "cloudshell_admin" {
  role       = aws_iam_role.cloudshell.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_security_group" "cloudshell" {
  provider    = aws.ap-northeast-2
  name        = "${var.project_name}-cloudshell-sg"
  description = "VPC CloudShell egress"
  vpc_id      = aws_vpc.this.id

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project_name}-cloudshell-sg" }
}

output "cloudshell_sg_id" { value = aws_security_group.cloudshell.id }
