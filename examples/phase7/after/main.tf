# Synthetic declarations for offline assessment only.
resource "aws_s3_bucket_public_access_block" "archive" {
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "database" {
  publicly_accessible = false
  storage_encrypted   = true
}
