resource "aws_db_instance" "demo" {
  publicly_accessible = true
  storage_encrypted   = false
}
