# File: terraform/backend-worm.tf
# WHY: Låser Terraform v1.16.6 remote state i MinIO/S3 WORM med native S3 state-locking
terraform {
  required_version = ">= 1.16.6"

  backend "s3" {
    bucket                      = "tfstate-worm"
    key                         = "ehalsa-platform/prod/terraform.tfstate"
    region                      = "eu-north-1"
    endpoints                   = { s3 = "https://minio-worm.ehalsa.internal:9000" }
    use_lockfile                = true
    encrypt                     = true
    skip_credentials_validation = true
    skip_metadata_api_check     = true
    skip_region_validation      = true
    use_path_style              = true
  }
}
