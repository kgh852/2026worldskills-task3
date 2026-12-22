resource "random_string" "bucket_random" {
  length  = 4
  upper   = false
  numeric = false
  special = false
}

module "log_bucket" {
  providers = { aws = aws.ap-northeast-2 }
  source    = "terraform-aws-modules/s3-bucket/aws"
  version   = "~> 4.7"

  bucket = "${var.project_name}-cloud-bucket-${random_string.bucket_random.result}"
  acl    = "log-delivery-write"

  control_object_ownership = true
  object_ownership         = "ObjectWriter"
  force_destroy            = true

  versioning = { enabled = true }

  lifecycle_rule = [{
    id                                     = "gc"
    enabled                                = true
    abort_incomplete_multipart_upload_days = 1
    noncurrent_version_expiration          = { days = 14 }
  }]

  attach_deny_insecure_transport_policy = true
  attach_elb_log_delivery_policy        = true
  attach_lb_log_delivery_policy         = true
}

resource "aws_s3_bucket" "images" {
  provider      = aws.ap-northeast-2
  bucket        = "${var.project_name}-images-${random_string.bucket_random.result}"
  force_destroy = true
  tags          = { Name = "${var.project_name}-images" }
}

resource "aws_s3_bucket_versioning" "images" {
  provider = aws.ap-northeast-2
  bucket   = aws_s3_bucket.images.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_public_access_block" "images" {
  provider                = aws.ap-northeast-2
  bucket                  = aws_s3_bucket.images.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_cloudfront_origin_access_control" "images" {
  provider                          = aws.us-east-1
  name                              = "${var.project_name}-images-oac"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_s3_bucket_policy" "images_oac" {
  provider   = aws.ap-northeast-2
  bucket     = aws_s3_bucket.images.id
  depends_on = [aws_s3_bucket_public_access_block.images]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowCloudFrontOACGetObject"
        Effect    = "Allow"
        Principal = { Service = "cloudfront.amazonaws.com" }
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.images.arn}/*"
        Condition = {
          StringEquals = { "AWS:SourceArn" = aws_cloudfront_distribution.cf.arn }
        }
      },
      {

        Sid       = "AllowCloudFrontOACListBucket"
        Effect    = "Allow"
        Principal = { Service = "cloudfront.amazonaws.com" }
        Action    = "s3:ListBucket"
        Resource  = aws_s3_bucket.images.arn
        Condition = {
          StringEquals = { "AWS:SourceArn" = aws_cloudfront_distribution.cf.arn }
        }
      }
    ]
  })
}

output "images_bucket" { value = aws_s3_bucket.images.id }
output "log_bucket" { value = module.log_bucket.s3_bucket_id }

resource "aws_s3_object" "bootstrap_app" {
  provider = aws.ap-northeast-2
  for_each = fileset("${path.module}/app", "**")
  bucket   = module.log_bucket.s3_bucket_id
  key      = "bootstrap/app/${each.value}"
  source   = "${path.module}/app/${each.value}"
  etag     = filemd5("${path.module}/app/${each.value}")
}

resource "aws_s3_object" "bootstrap_sql" {
  provider = aws.ap-northeast-2
  for_each = fileset("${path.module}/manifest/sql", "*")
  bucket   = module.log_bucket.s3_bucket_id
  key      = "bootstrap/sql/${each.value}"
  source   = "${path.module}/manifest/sql/${each.value}"
  etag     = filemd5("${path.module}/manifest/sql/${each.value}")
}

resource "aws_s3_object" "bootstrap_oneshot" {
  provider = aws.ap-northeast-2
  bucket   = module.log_bucket.s3_bucket_id
  key      = "bootstrap/oneshot.sh"
  source   = "${path.module}/manifest/oneshot.sh"
  etag     = filemd5("${path.module}/manifest/oneshot.sh")
}
