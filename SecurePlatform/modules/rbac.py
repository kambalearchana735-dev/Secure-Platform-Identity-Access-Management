from functools import wraps
from flask import session, redirect


def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return redirect("/login")

        return function(*args, **kwargs)

    return wrapper


def role_required(required_role):

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                return redirect("/login")

            if session.get("role") != required_role:
                return "Access Denied: You do not have permission to access this page.", 403

            return function(*args, **kwargs)

        return wrapper

    return decorator


def roles_required(*allowed_roles):

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                return redirect("/login")

            if session.get("role") not in allowed_roles:
                return "Access Denied: Insufficient permissions.", 403

            return function(*args, **kwargs)

        return wrapper

    return decorator
