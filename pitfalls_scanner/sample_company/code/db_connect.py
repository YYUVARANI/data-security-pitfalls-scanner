# Sample company code with COMMON DATA SECURITY PITFALLS (for learning only, all values are fake)
import psycopg2

DB_HOST = "10.0.0.5"
db_password = "Admin@123"
API_KEY = "sk_live_51HxAbCdEf123456"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"

def connect():
    return psycopg2.connect(host=DB_HOST, user="admin", password=db_password)
