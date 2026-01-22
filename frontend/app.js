const API_URL = "http://localhost:3000/api/v1/auth";

async function login() {
  const email = document.getElementById("email").value;
  const password = document.getElementById("password").value;
  const resultDiv = document.getElementById("result");

  resultDiv.textContent = "Procesando...";

  try {
    const response = await fetch(`${API_URL}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });

    const data = await response.json(); // ojo: el endpoint mock devuelve texto o json según implementación

    // manejamos la respuesta (en el mock actual devolvemos texto plano en un caso y nada en otro, ajustamos)
    resultDiv.textContent = JSON.stringify(data, null, 2);

    if (response.ok) {
      // mostrar área segura (simulado)
      // en un caso real guardaríamos el token en localStorage/cookie
    }
  } catch (error) {
    resultDiv.textContent = "Error: " + error.message;
  }
}

function testProtected() {
  alert("Aquí se enviaría el token en el header Authorization: Bearer <token>");
}

function logout() {
  location.reload();
}
