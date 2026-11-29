document.getElementById("year").textContent = new Date().getFullYear();

document.getElementById("contact-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const name = document.getElementById("name").value.trim();
  const messages = JSON.parse(localStorage.getItem("messages") || "[]");
  messages.push({ name, message: document.getElementById("message").value.trim(), at: Date.now() });
  localStorage.setItem("messages", JSON.stringify(messages));
  document.getElementById("thanks").textContent = `Thanks, ${name}! (${messages.length} message(s) saved in this browser)`;
  event.target.reset();
});
