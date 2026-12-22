resource "aws_ecr_repository" "user" {
  provider             = aws.ap-northeast-2
  name                 = "user"
  image_tag_mutability = "MUTABLE"
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_repository" "product" {
  provider             = aws.ap-northeast-2
  name                 = "product"
  image_tag_mutability = "MUTABLE"
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_repository" "stress" {
  provider             = aws.ap-northeast-2
  name                 = "stress"
  image_tag_mutability = "MUTABLE"
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
}

output "ecr_user_url" { value = aws_ecr_repository.user.repository_url }
output "ecr_product_url" { value = aws_ecr_repository.product.repository_url }
output "ecr_stress_url" { value = aws_ecr_repository.stress.repository_url }
