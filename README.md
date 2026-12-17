# TaskFlow — Secure Task Assignment System

**TaskFlow** is an educational web-based task management system developed using Python, Flask, and SQLite. It is designed for small teams to organize tasks, assign responsibilities, and monitor task progress through a centralized dashboard.

The project combines basic project management functionality with practical cybersecurity mechanisms.

---

## 🚀 Key Features

- **User Authentication** — Secure user registration and login.
- **Role-Based Access Control (RBAC)** — Separate Admin and Member permissions.
- **Task Management** — Create, assign, and manage team tasks.
- **Task Status Tracking** — Track tasks through To Do, In Progress, and Completed statuses.
- **Dashboard** — View task statistics and team activity.
- **User Management** — Manage team members.
- **Security Event Logging** — Record security-related events.
- **Access Restrictions** — Members can update only tasks assigned to them.

## 🔐 Security Features

Security is an important part of TaskFlow. The project implements several mechanisms to demonstrate secure web application development.

| Security Mechanism | Description |
|---|---|
| Password Hashing | Passwords are stored using Werkzeug's secure password hashing functions. |
| CSRF Protection | POST requests include CSRF token validation. |
| Role-Based Access Control | Admin and Member roles have different permissions. |
| Parameterized SQL Queries | Helps prevent SQL injection attacks. |
| Jinja Autoescaping | Helps protect against Cross-Site Scripting (XSS). |
| Session Management | Uses Flask sessions and session cookie settings. |
| Login Throttling | Basic in-memory protection against repeated failed login attempts. |

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| SQLite | Database management |
| HTML5 | Page structure |
| CSS3 | User interface styling |
| Werkzeug | Password hashing |
| Jinja2 | HTML templating |

## 📂 Project Structure

```text
TaskFlow/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── static/
│   └── style.css
│
└── templates/
    ├── base.html
    ├── login.html
    ├── register.html
    ├── dashboard.html
    ├── create_task.html
    ├── tasks.html
    ├── team.html
    ├── security.html
    └── error.html
```

## ⚙️ Installation and Setup

### Requirements

- Python 3.10 or newer
- pip
- VS Code (recommended)

### 1. Clone the repository

```bash
git clone https://github.com/FerzaliNuray/TaskFlow.git
```

### 2. Navigate to the project directory

```bash
cd TaskFlow
```

### 3. Create a virtual environment

**Windows:**

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

**macOS/Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
python app.py
```

### 6. Open the application

Visit the following address in your browser:

```text
http://127.0.0.1:5000
```

## 👥 User Roles

TaskFlow supports two user roles:

**Admin**
- Access the administrative dashboard.
- Create and assign tasks.
- Manage team members.
- Monitor task progress.

**Member**
- View assigned tasks.
- Update the status of assigned tasks.
- Access relevant team information.

The first registered account automatically receives the Admin role. All subsequent accounts receive the Member role.

For testing, register at least two accounts using separate browser sessions.

## 👨‍💻 Four-Person Team Project

The project was organized into four main areas of responsibility:

| Area | Responsibility |
|---|---|
| Frontend | HTML templates and CSS styling |
| Backend | Flask routes and application logic |
| Database | SQLite schema and database queries |
| Cybersecurity | Security mechanisms and security review |

## ⚠️ Educational Limitations

TaskFlow is an educational classroom prototype and is not intended for production use.

Some security limitations include:

- The login throttling mechanism uses in-memory storage and resets when the server restarts.
- The throttling mechanism is not shared between multiple server workers.
- Password reset and email verification are not implemented.
- Administrative actions require more comprehensive auditing.

For a real-world deployment, additional security measures are necessary, including:

- HTTPS configuration.
- A strong, randomly generated `SECRET_KEY`.
- Persistent rate limiting.
- Password reset and email verification.
- Comprehensive security testing.
- Administrative activity auditing.

For HTTPS deployment, configure `COOKIE_SECURE=1` and use a strong `SECRET_KEY`.

The Flask development server should not be exposed directly to the public internet.

---

## 📌 Project Information

**Project Name:** TaskFlow  
**Project Type:** Educational Web Application  
**Backend:** Python / Flask  
**Database:** SQLite  
**Focus:** Task Management and Web Application Security

**Developed as a four-person educational project.**s