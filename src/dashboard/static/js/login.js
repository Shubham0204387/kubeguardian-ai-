// ============================================================
// KubeGuardian AI - Login Page JavaScript
// ============================================================

const API_BASE = "/api";

// ============================================================
// HANDLE LOGIN
// ============================================================
async function handleLogin(event) {
    event.preventDefault();
    
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;
    const remember = document.getElementById("remember").checked;
    const errorEl = document.getElementById("error-message");
    const btn = document.getElementById("login-btn");
    const btnText = btn.querySelector(".btn-text");
    const btnIcon = btn.querySelector(".btn-icon");
    const btnLoader = btn.querySelector(".btn-loader");

    // Reset error
    errorEl.style.display = "none";
    errorEl.textContent = "";

    // Validate
    if (!username || !password) {
        showError("Please enter both username and password");
        return;
    }

    // Loading state
    btn.disabled = true;
    btnText.textContent = "Signing in...";
    btnIcon.style.display = "none";
    btnLoader.style.display = "inline-block";

    try {
        const response = await fetch(`${API_BASE}/auth/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Login failed");
        }

        // Store token
        if (remember) {
            localStorage.setItem("kubeguardian_token", data.token);
            localStorage.setItem("kubeguardian_user", JSON.stringify(data.user));
        } else {
            sessionStorage.setItem("kubeguardian_token", data.token);
            sessionStorage.setItem("kubeguardian_user", JSON.stringify(data.user));
        }

        // Success animation
        btnText.textContent = "Success! Redirecting...";
        btnLoader.innerHTML = '<i class="fas fa-check"></i>';
        
        setTimeout(() => {
            window.location.href = "/";
        }, 500);

    } catch (error) {
        console.error("Login error:", error);
        showError(error.message || "Invalid credentials");
        
        // Reset button
        btn.disabled = false;
        btnText.textContent = "Sign In";
        btnIcon.style.display = "inline-block";
        btnLoader.style.display = "none";
    }
}

// ============================================================
// SHOW ERROR
// ============================================================
function showError(message) {
    const errorEl = document.getElementById("error-message");
    errorEl.textContent = message;
    errorEl.style.display = "flex";
    
    // Shake animation
    errorEl.style.animation = "none";
    setTimeout(() => {
        errorEl.style.animation = "shake 0.4s ease";
    }, 10);
}

// ============================================================
// TOGGLE PASSWORD VISIBILITY
// ============================================================
function togglePassword() {
    const passwordInput = document.getElementById("password");
    const toggleIcon = document.getElementById("toggle-icon");
    
    if (passwordInput.type === "password") {
        passwordInput.type = "text";
        toggleIcon.classList.remove("fa-eye");
        toggleIcon.classList.add("fa-eye-slash");
    } else {
        passwordInput.type = "password";
        toggleIcon.classList.remove("fa-eye-slash");
        toggleIcon.classList.add("fa-eye");
    }
}

// ============================================================
// AUTO-FILL CREDENTIALS
// ============================================================
function autofillCredentials() {
    document.getElementById("username").value = "admin";
    document.getElementById("password").value = "admin123";
    document.getElementById("username").focus();
}

// ============================================================
// FORGOT PASSWORD MESSAGE
// ============================================================
function showForgotMessage(event) {
    event.preventDefault();
    alert("Password reset is not available in demo mode.\n\nPlease contact your administrator or use the default credentials:\n\nUsername: admin\nPassword: admin123");
}

// ============================================================
// CHECK IF ALREADY LOGGED IN
// ============================================================
async function checkExistingSession() {
    const token = localStorage.getItem("kubeguardian_token") || 
                  sessionStorage.getItem("kubeguardian_token");
    
    if (!token) return;
    
    try {
        const response = await fetch(`${API_BASE}/auth/verify`, {
            headers: { "Authorization": `Bearer ${token}` }
        });
        
        if (response.ok) {
            const data = await response.json();
            if (data.valid) {
                window.location.href = "/";
            }
        }
    } catch (error) {
        console.log("No valid session");
    }
}

// ============================================================
// INIT
// ============================================================
document.addEventListener("DOMContentLoaded", () => {
    checkExistingSession();
    
    // Enter key support
    document.getElementById("password").addEventListener("keypress", (e) => {
        if (e.key === "Enter") {
            handleLogin(e);
        }
    });
});