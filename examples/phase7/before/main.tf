# Synthetic declarations for offline assessment only.
resource "aws_s3_bucket_public_access_block" "archive" {
  block_public_acls       = false
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = true
}

resource "aws_db_instance" "database" {
  publicly_accessible = true
  storage_encrypted   = false
}
