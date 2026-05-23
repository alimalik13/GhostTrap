# Use a lightweight official Python runtime as base
FROM python:3.10-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Set the working directory in container
WORKDIR /app

# Install system dependencies (paramiko compilation tools if needed)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy only requirements first to leverage Docker cache
COPY requirements.txt .

# Install Python requirements
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application code
COPY . .

# Expose ports:
# - 2222: SSH Honeypot decoy
# - 8080: HTTP Honeypot decoy
# - 5000: Flask Dashboard
EXPOSE 2222 8080 5000

# Create volume mounts for database persistence
VOLUME ["/app/database"]

# Command to execute the platform
CMD ["python", "app.py"]
