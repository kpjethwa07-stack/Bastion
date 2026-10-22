# Bastion — Security and Policy Enforcement Platform

#### Video Demo: https://youtu.be/DMimN9Z5P9E

#### Description:

Bastion is a security policy enforcement simulation built with Python, Flask, SQLite, HTML, and CSS. It demonstrates how an application can evaluate action requests, apply predefined policies, manage approval workflows, and maintain an audit log.

This project was developed as my CS50x final project to apply programming concepts to a practical web application. The main goal was to understand how policy-based decisions can be implemented and recorded in a structured way.

## Features

### Policy Evaluation

Bastion accepts simulated actions such as reading, writing, and deleting resources. It evaluates each request against predefined rules and returns one of three decisions:

- **ALLOW:** The requested action is permitted.
- **DENY:** The requested action is not permitted.
- **REQUIRES APPROVAL:** The request requires human review.

### Approval Workflow

Requests requiring approval are initially marked as pending. Users can approve or reject these requests through the web interface. The application updates the approval status and prevents an already processed request from being processed again through the approval endpoint.

This is a simulated workflow and does not perform actual file deletion.

### Audit Logging

Bastion uses SQLite to record request details, including the timestamp, action, resource, decision, reason, and approval status. These records allow users to review previous requests and understand how the application evaluated them.

### Decision Filtering

The audit log can be filtered by decision type, making it easier to review allowed requests, denied requests, and requests requiring approval.

### Input Validation and Testing

The application validates submitted actions, resources, and approval decisions. It also includes automated tests for policy evaluation, input validation, database logging, and approval handling.

The test suite contains 15 tests that passed during development.

## Technology Stack

- **Python:** Application logic and policy evaluation.
- **Flask:** Web framework and request routing.
- **SQLite:** Persistent audit log storage.
- **HTML:** Web page structure.
- **CSS:** User interface styling.
- **Pytest:** Automated testing.

## Project Structure

- `app.py` contains the Flask routes, policy rules, database operations, input validation, and approval handling.
- `test_app.py` contains automated tests for the application's core functionality.
- `bastion.db` stores audit log records.
- `requirements.txt` lists the Python dependencies.
- `templates/index.html` defines the web interface.
- `static/style.css` contains the styling for the application.
- `README.md` documents the project, features, setup, and limitations.

## Installation and Setup

### Requirements

Python 3 and pip must be installed.

### 1. Install dependencies

From the project directory, run:

```bash
python -m pip install -r requirements.txt
```

### 2. Start the application

```bash
python -m flask --app app run --debug
```

Open the local URL displayed in the terminal to access Bastion.

### 3. Run the tests

```bash
python -m pytest -v
```

The test suite verifies core policy decisions, validation, audit logging, and approval handling.

## Design Decisions

Flask was selected because it provides a straightforward way to build a Python web application without introducing a large framework. SQLite was chosen because it provides persistent storage without requiring a separate database server.

The predefined policy rules keep the initial implementation understandable and make it possible to demonstrate the decision-making process. Separating the HTML template, CSS, application logic, and tests also makes the project easier to maintain.

## Current Limitations

Bastion is an educational simulation, not a production security system. Its policy rules are predefined, and it does not implement authentication, role-based access control, or CSRF protection. Audit records are stored locally and are not tamper-resistant. Approval decisions update application status but do not execute actual file operations.

## Future Development

Potential improvements include configurable policy rules, authentication, role-based access control, stronger audit integrity, expanded automated testing, and production-ready deployment.

These improvements are planned for future versions and are not part of the current MVP.

## Learning Outcomes

Developing Bastion provided practical experience with Flask routing, Python application logic, SQLite database operations, input validation, approval workflows, and automated testing. It also helped me understand the distinction between an educational prototype and a production-ready security application.

## Acknowledgements

Developed as part of **CS50x — Introduction to Computer Science**, offered by Harvard University.

**Bastion — Make the right decision. Keep systems safe.**
