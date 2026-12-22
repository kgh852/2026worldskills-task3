variable "db_password" {
  type      = string
  sensitive = true
}

locals {
  db_username = "admin"
  rds_proxy   = true
}

resource "aws_db_instance" "apdev" {
  identifier                      = "apdev-rds-instance"
  engine                          = "mysql"
  engine_version                  = "8.0"
  instance_class                  = "db.t3.micro"
  db_name                         = "dev"
  port                            = 3306
  multi_az                        = true
  allocated_storage               = 900
  storage_type                    = "gp3"
  username                        = local.db_username
  password                        = var.db_password
  db_subnet_group_name            = aws_db_subnet_group.rds[2].name
  vpc_security_group_ids          = [aws_security_group.rds.id]
  parameter_group_name            = aws_db_parameter_group.apdev.name
  skip_final_snapshot             = true
  deletion_protection             = false
  backup_retention_period         = 7
  enabled_cloudwatch_logs_exports = ["audit", "error", "general", "slowquery"]
  apply_immediately               = true
}

resource "aws_db_parameter_group" "apdev" {
  name   = "apdev-rds-pg"
  family = "mysql8.0"

  parameter {
    name         = "max_connections"
    value        = "300"
    apply_method = "immediate"
  }
  parameter {
    name         = "wait_timeout"
    value        = "10"
    apply_method = "immediate"
  }
  parameter {
    name         = "time_zone"
    value        = "Asia/Seoul"
    apply_method = "immediate"
  }
  parameter {
    name         = "slow_query_log"
    value        = "1"
    apply_method = "immediate"
  }
  parameter {
    name         = "long_query_time"
    value        = "1"
    apply_method = "immediate"
  }
  parameter {
    name         = "innodb_buffer_pool_size"
    value        = "{DBInstanceClassMemory*3/4}"
    apply_method = "pending-reboot"
  }

  tags = { Name = "apdev-rds-pg" }
}

resource "aws_security_group" "rds" {
  name   = "${var.project_name}-rds-sg"
  vpc_id = aws_vpc.this.id

  ingress {
    protocol    = "tcp"
    from_port   = 3306
    to_port     = 3306
    cidr_blocks = [local.vpc_cidr]
  }
  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project_name}-rds-sg" }
}

resource "aws_secretsmanager_secret" "rds_password" {
  name                    = "${var.project_name}-rds-master-password"
  recovery_window_in_days = 0
  tags                    = { Name = "${var.project_name}-rds-password-secret" }
}

resource "aws_secretsmanager_secret_version" "rds_password" {
  secret_id     = aws_secretsmanager_secret.rds_password.id
  secret_string = jsonencode({ username = local.db_username, password = var.db_password })
}

resource "aws_iam_role" "rds_proxy_role" {
  count = local.rds_proxy ? 1 : 0
  name  = "${var.project_name}-rds-proxy-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "rds.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_policy" "rds_proxy_policy" {
  count = local.rds_proxy ? 1 : 0
  name  = "${var.project_name}-rds-proxy-policy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.rds_password.arn }]
  })
}

resource "aws_iam_role_policy_attachment" "rds_proxy_attach" {
  count      = local.rds_proxy ? 1 : 0
  role       = aws_iam_role.rds_proxy_role[0].name
  policy_arn = aws_iam_policy.rds_proxy_policy[0].arn
}

resource "aws_db_proxy" "rds_proxy" {
  count                  = local.rds_proxy ? 1 : 0
  name                   = "${var.project_name}-rds-proxy"
  engine_family          = "MYSQL"
  idle_client_timeout    = 1200
  require_tls            = false
  role_arn               = aws_iam_role.rds_proxy_role[0].arn
  vpc_security_group_ids = [aws_security_group.rds.id]
  vpc_subnet_ids         = [aws_subnet.this["2-0"].id, aws_subnet.this["2-1"].id]

  auth {
    auth_scheme               = "SECRETS"
    iam_auth                  = "DISABLED"
    secret_arn                = aws_secretsmanager_secret.rds_password.arn
    client_password_auth_type = "MYSQL_NATIVE_PASSWORD"
  }
  tags = { Name = "${var.project_name}-rds-proxy" }
}

resource "aws_db_proxy_default_target_group" "proxy_tg" {
  count         = local.rds_proxy ? 1 : 0
  db_proxy_name = aws_db_proxy.rds_proxy[0].name
  connection_pool_config {
    connection_borrow_timeout    = 120
    max_connections_percent      = 100
    max_idle_connections_percent = 50
  }
}

resource "aws_db_proxy_target" "proxy_target" {
  count                  = local.rds_proxy ? 1 : 0
  db_instance_identifier = aws_db_instance.apdev.identifier
  db_proxy_name          = aws_db_proxy.rds_proxy[0].name
  target_group_name      = aws_db_proxy_default_target_group.proxy_tg[0].name
  depends_on             = [aws_db_proxy_default_target_group.proxy_tg, aws_db_instance.apdev]
}

output "rds_proxy_endpoint" {
  value = local.rds_proxy ? aws_db_proxy.rds_proxy[0].endpoint : aws_db_instance.apdev.address
}
