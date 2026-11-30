# Secure Platform for Identity, Access Control & Digital Asset Management

## Project Overview

Secure Platform is a Python Flask-based web application designed to provide secure identity management, role-based access control, multi-factor authentication and digital asset management.

It provides separate dashboards and permissions for administrators, managers and regular users.

## Objectives

- Implement secure user authentication.
- Provide Role-Based Access Control (RBAC).
- Implement Multi-Factor Authentication (MFA).
- Manage and share digital documents.
- Maintain audit logs.
- Restrict unauthorized access.

## Main Features

### Authentication
- User registration and login.
- Password hashing.
- Email OTP verification for regular users.

### Role-Based Access Control
- Administrator dashboard.
- Manager dashboard.
- Regular user dashboard.
- Role-specific access permissions.

### Digital Asset Management
- Document management.
- Document sharing.
- Authorized viewing and downloading.

### Audit Logging
- User activity tracking.
- Login and logout records.
- Failed login and MFA event tracking.

### Security Dashboard
- User statistics.
- File statistics.
- Audit log monitoring.
- Security score display.

## Technologies Used

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- Flask-Mail
- Mailpit

## Project Structure

- app.py
- database/
- modules/
- templates/
- static/
- uploads/
- requirements.txt

## Installation

1. Clone this repository.
2. Create a Python virtual environment.
3. Install dependencies using requirements.txt.
4. Configure the Flask secret key and email settings.
5. Start Mailpit for local email testing.
6. Run the Flask application using python app.py.
7. Open http://127.0.0.1:5000 in your browser.

## Security Notice

This project is developed for educational purposes.
Use fictional test accounts and never publish real credentials,
database information or private documents.

## Author

Cybersecurity Student