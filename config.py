from werkzeug.security import generate_password_hash

# Replace with your actual password
plain_password = "admin@123"
hashed_password = generate_password_hash(plain_password)

print("Hashed Password:", hashed_password)
