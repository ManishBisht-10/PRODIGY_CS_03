"""Password complexity checker.

This script evaluates a password based on a set of common security rules:
- minimum length
- uppercase letters
- lowercase letters
- numbers
- special characters

It then assigns a score and classifies the result as Weak, Medium, or Strong.
The script also provides friendly feedback and includes a small built-in test suite.
"""

import re
import sys


MIN_LENGTH = 8


def _validate_password(password):
    """Return (is_valid, message). Handles null, empty, and wrong-type input."""
    if password is None:
        return False, "Password cannot be empty. Please enter a password."

    if not isinstance(password, str):
        return False, "Password must be text. Please enter a valid password."

    if password.strip() == "":
        return False, "Password cannot be empty. Please enter a password."

    return True, ""


def check_password_strength(password):
    """Evaluate a password and return a dictionary with the score and details.

    The score is out of 100. Each rule is checked independently:
    - minimum length: 25 points
    - uppercase letters: 20 points
    - lowercase letters: 20 points
    - numbers: 20 points
    - special characters: 15 points

    The total can therefore be 100 when all rules are satisfied.
    """
    is_valid, error_message = _validate_password(password)

    if not is_valid:
        return {
            "score": 0,
            "strength": "Weak",
            "valid": False,
            "error": error_message,
            "criteria": {
                "minimum_length": False,
                "uppercase": False,
                "lowercase": False,
                "numbers": False,
                "special_characters": False,
            },
            "missing": [
                "minimum length",
                "uppercase letters",
                "lowercase letters",
                "numbers",
                "special characters",
            ],
        }

    score = 0
    criteria = {
        "minimum_length": len(password) >= MIN_LENGTH,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "numbers": bool(re.search(r"\d", password)),
        "special_characters": bool(re.search(r"[^A-Za-z0-9]", password)),
    }

    if criteria["minimum_length"]:
        score += 25
    if criteria["uppercase"]:
        score += 20
    if criteria["lowercase"]:
        score += 20
    if criteria["numbers"]:
        score += 20
    if criteria["special_characters"]:
        score += 15

    if score < 50:
        strength = "Weak"
    elif score < 80:
        strength = "Medium"
    else:
        strength = "Strong"

    missing = []
    if not criteria["minimum_length"]:
        missing.append("minimum length")
    if not criteria["uppercase"]:
        missing.append("uppercase letters")
    if not criteria["lowercase"]:
        missing.append("lowercase letters")
    if not criteria["numbers"]:
        missing.append("numbers")
    if not criteria["special_characters"]:
        missing.append("special characters")

    return {
        "score": score,
        "strength": strength,
        "valid": True,
        "error": "",
        "criteria": criteria,
        "missing": missing,
    }


def provide_feedback(password):
    """Return a list of useful, beginner-friendly improvement tips."""
    result = check_password_strength(password)

    if not result["valid"]:
        return [result["error"]]

    feedback = [
        f"Your password is {result['strength']} with a score of {result['score']}/100."
    ]

    if not result["criteria"]["minimum_length"]:
        feedback.append(f"Increase the length to at least {MIN_LENGTH} characters.")

    if not result["criteria"]["uppercase"]:
        feedback.append("Add at least one uppercase letter (for example, A or B).")

    if not result["criteria"]["lowercase"]:
        feedback.append("Add at least one lowercase letter (for example, a or b).")

    if not result["criteria"]["numbers"]:
        feedback.append("Include at least one number (for example, 1, 7, or 9).")

    if not result["criteria"]["special_characters"]:
        feedback.append("Include at least one special character such as !, @, #, $, or %.")

    if result["strength"] != "Strong":
        feedback.append("Try combining uppercase letters, lowercase letters, numbers, and symbols to make the password stronger.")

    return feedback


def run_tests():
    """Basic test cases for weak, medium, strong, and incomplete passwords."""
    test_cases = [
        ("weak", "password", "Weak"),
        ("medium", "MyPassword", "Medium"),
        ("strong", "MyP@ssw0rd!", "Strong"),
        ("incomplete", "abc", "Weak"),
    ]

    for _, password, expected_strength in test_cases:
        result = check_password_strength(password)
        assert result["strength"] == expected_strength, (
            f"Expected {expected_strength} for {password!r}, got {result['strength']}"
        )
        assert isinstance(result["criteria"], dict)
        assert isinstance(provide_feedback(password), list)

    # Extra validation check for empty input.
    empty_result = check_password_strength("")
    assert empty_result["valid"] is False
    assert "empty" in empty_result["error"].lower()
    assert provide_feedback("")[0].lower().startswith("password cannot be empty")

    print("All tests passed.")


def main():
    """Ask the user for a password and print the evaluation result."""
    try:
        password = input("Enter a password: ")
    except KeyboardInterrupt:
        print("\nInput cancelled.")
        return
    except EOFError:
        print("\nNo input received.")
        return

    result = check_password_strength(password)

    if not result["valid"]:
        print(result["error"])
        return

    print(f"Password strength: {result['strength']} (Score: {result['score']}/100)")
    print("Feedback:")

    for item in provide_feedback(password):
        print(f"- {item}")


if __name__ == "__main__":
    # Run tests when the script is started with a test flag.
    # Otherwise, the program asks the user for a password.
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        run_tests()
    else:
        main()
