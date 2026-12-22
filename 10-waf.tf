locals {
  waf_excluded_headers = [
    "user-agent",
    "content-type",
    "accept",
    "host",
    "accept-encoding",
    "content-length",
    "authorization",
    "cache-control",
    "connection",
    "origin",
    "referer",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-amzn-trace-id",
    "x-amz-cf-id",
    "via",
    "cookie",
    "cloudfront-viewer-country",
  ]
}

resource "aws_cloudwatch_log_group" "waf_logs" {
  provider          = aws.us-east-1
  name              = "aws-waf-logs-${var.project_name}"
  retention_in_days = 7
  tags              = { Name = "${var.project_name}-waf-logs" }
}

resource "aws_wafv2_web_acl_logging_configuration" "waf_logging" {
  provider                = aws.us-east-1
  resource_arn            = aws_wafv2_web_acl.waf.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf_logs.arn]
}

resource "aws_wafv2_web_acl" "waf" {
  provider    = aws.us-east-1
  name        = "${var.project_name}-waf"
  scope       = "CLOUDFRONT"
  description = "WAF for CloudFront - KR only, managed rules, custom blocks"

  default_action {
    allow {}
  }

  rule {
    name     = "HeaderWhitelist"
    priority = 0
    action {
      block {}
    }
    statement {
      size_constraint_statement {
        field_to_match {
          headers {
            match_pattern {
              excluded_headers = local.waf_excluded_headers
            }
            match_scope       = "KEY"
            oversize_handling = "NO_MATCH"
          }
        }
        comparison_operator = "GT"
        size                = 0
        text_transformation {
          priority = 0
          type     = "NONE"
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "HeaderWhitelist"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 11
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesCommonRuleSet"

        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            allow {}
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "CommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 2
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "KnownBadInputs"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 3
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesSQLiRuleSet"

        scope_down_statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = "/healthcheck"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "SQLiRuleSet"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesAmazonIpReputationList"
    priority = 4
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesAmazonIpReputationList"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "IpReputationList"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "GeoBlockNonKR"
    priority = 5
    action {
      block {}
    }
    statement {
      not_statement {
        statement {
          geo_match_statement {
            country_codes = ["KR"]
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "GeoBlockNonKR"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "BlockInvalidUUID"
    priority = 6
    action {
      block {}
    }
    statement {
      and_statement {
        statement {
          byte_match_statement {
            search_string         = "uuid="
            positional_constraint = "CONTAINS"
            field_to_match {
              query_string {}
            }
            text_transformation {
              priority = 0
              type     = "URL_DECODE"
            }
          }
        }
        statement {
          not_statement {
            statement {
              regex_pattern_set_reference_statement {
                arn = aws_wafv2_regex_pattern_set.uuid_pattern.arn
                field_to_match {
                  query_string {}
                }
                text_transformation {
                  priority = 0
                  type     = "URL_DECODE"
                }
              }
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "BlockInvalidUUID"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "BlockSuspiciousUserAgent"
    priority = 8
    action {
      block {}
    }
    statement {
      regex_pattern_set_reference_statement {
        arn = aws_wafv2_regex_pattern_set.bad_user_agents.arn
        field_to_match {
          single_header {
            name = "user-agent"
          }
        }
        text_transformation {
          priority = 0
          type     = "LOWERCASE"
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "BlockSuspiciousUserAgent"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "BlockSpoofedXFF"
    priority = 9
    action {
      block {}
    }
    statement {
      regex_match_statement {
        regex_string = "^(127\\.|10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.|169\\.254\\.|0\\.)"
        field_to_match {
          single_header {
            name = "x-forwarded-for"
          }
        }
        text_transformation {
          priority = 0
          type     = "NONE"
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "BlockSpoofedXFF"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "BlockUnknownPath"
    priority = 1
    action {
      block {
        custom_response {
          response_code = 404
        }
      }
    }
    statement {
      not_statement {
        statement {
          or_statement {
            statement {
              byte_match_statement {
                search_string         = "/v1/user"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/v1/product"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/v1/stress"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/images"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "BlockUnknownPath"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "BlockOversizedBody"
    priority = 7
    action {
      block {}
    }
    statement {
      and_statement {
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = "/v1/product"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
        statement {
          size_constraint_statement {
            comparison_operator = "GT"
            size                = 8192
            field_to_match {
              body {
                oversize_handling = "CONTINUE"
              }
            }
            text_transformation {
              priority = 0
              type     = "NONE"
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "BlockOversizedBody"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project_name}-waf"
    sampled_requests_enabled   = true
  }

  tags = { Name = "${var.project_name}-waf" }
}

resource "aws_wafv2_regex_pattern_set" "uuid_pattern" {
  provider    = aws.us-east-1
  name        = "${var.project_name}-uuid-pattern"
  scope       = "CLOUDFRONT"
  description = "Valid UUID v4 format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

  regular_expression {
    regex_string = "uuid=[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
  }
}

resource "aws_wafv2_regex_pattern_set" "bad_user_agents" {
  provider    = aws.us-east-1
  name        = "${var.project_name}-bad-ua"
  scope       = "CLOUDFRONT"
  description = "Known attack tool user-agent substrings"

  regular_expression {
    regex_string = "(attack|sqlmap|nmap|nikto|masscan|burpsuite|burp|metasploit|hydra|w3af|acunetix|zaproxy|dirbuster|gobuster|wpscan|havij|nessus|openvas|netsparker|appscan)"
  }
}

output "waf_arn" { value = aws_wafv2_web_acl.waf.arn }
