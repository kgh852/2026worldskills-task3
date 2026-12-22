locals {
  cf_allowed_methods = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
  cf_cached_methods  = ["GET", "HEAD"]
  cf_log_bucket      = "${module.log_bucket.s3_bucket_id}.s3.amazonaws.com"
  cf_log_prefix      = "cloudfront-logs/"
}

data "aws_cloudfront_cache_policy" "caching_disabled" { name = "Managed-CachingDisabled" }
data "aws_cloudfront_cache_policy" "caching_optimized" { name = "Managed-CachingOptimized" }
data "aws_cloudfront_origin_request_policy" "all_viewer" { name = "Managed-AllViewer" }

resource "aws_cloudfront_function" "strip_images_prefix" {
  provider = aws.us-east-1
  name     = "${var.project_name}-strip-images"
  runtime  = "cloudfront-js-2.0"
  publish  = true
  code     = <<-EOT
    function handler(event) {
      var req = event.request;
      req.uri = req.uri.replace(/^\/images/, '');
      if (req.uri === '') { req.uri = '/'; }
      return req;
    }
  EOT
}

resource "aws_cloudfront_cache_policy" "read_by_id" {
  provider    = aws.us-east-1
  name        = "${var.project_name}-read-by-id"
  default_ttl = 600
  max_ttl     = 3600
  min_ttl     = 60
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config { cookie_behavior = "none" }
    headers_config { header_behavior = "none" }
    query_strings_config {
      query_string_behavior = "whitelist"
      query_strings { items = ["id"] }
    }
  }
}

resource "aws_cloudfront_distribution" "cf" {
  provider = aws.us-east-1

  origin {
    domain_name              = aws_s3_bucket.images.bucket_regional_domain_name
    origin_id                = "s3-images"
    origin_access_control_id = aws_cloudfront_origin_access_control.images.id
  }

  origin {
    domain_name = var.alb_dns_name
    origin_id   = "alb-origin"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }

  enabled         = true
  is_ipv6_enabled = false
  web_acl_id      = aws_wafv2_web_acl.waf.arn

  logging_config {
    bucket          = local.cf_log_bucket
    prefix          = local.cf_log_prefix
    include_cookies = false
  }

  ordered_cache_behavior {
    path_pattern           = "/images/*"
    target_origin_id       = "s3-images"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    cache_policy_id        = data.aws_cloudfront_cache_policy.caching_optimized.id
    compress               = true
    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.strip_images_prefix.arn
    }
  }

  ordered_cache_behavior {
    path_pattern             = "/v1/user*"
    target_origin_id         = "alb-origin"
    viewer_protocol_policy   = "allow-all"
    allowed_methods          = local.cf_allowed_methods
    cached_methods           = local.cf_cached_methods
    cache_policy_id          = data.aws_cloudfront_cache_policy.caching_disabled.id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id
    compress                 = true
  }

  ordered_cache_behavior {
    path_pattern             = "/v1/product*"
    target_origin_id         = "alb-origin"
    viewer_protocol_policy   = "allow-all"
    allowed_methods          = local.cf_allowed_methods
    cached_methods           = local.cf_cached_methods
    cache_policy_id          = aws_cloudfront_cache_policy.read_by_id.id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id
    compress                 = true
  }

  ordered_cache_behavior {
    path_pattern             = "/v1/stress*"
    target_origin_id         = "alb-origin"
    viewer_protocol_policy   = "allow-all"
    allowed_methods          = local.cf_allowed_methods
    cached_methods           = local.cf_cached_methods
    cache_policy_id          = data.aws_cloudfront_cache_policy.caching_disabled.id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id
    compress                 = true
  }

  default_cache_behavior {
    target_origin_id         = "alb-origin"
    viewer_protocol_policy   = "allow-all"
    allowed_methods          = local.cf_allowed_methods
    cached_methods           = local.cf_cached_methods
    cache_policy_id          = data.aws_cloudfront_cache_policy.caching_disabled.id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id
    compress                 = true
  }

  price_class = "PriceClass_All"
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }

  tags = { Name = "${var.project_name}-cdn" }
}

output "cloudfront_domain_name" { value = aws_cloudfront_distribution.cf.domain_name }
output "cloudfront_distribution_id" { value = aws_cloudfront_distribution.cf.id }
