"use strict";

// Sends the contact form without reloading the page; status is announced by the live region.
const form = document.getElementById("contact-form");
const status = document.getElementById("statut");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!form.checkValidity()) {
    status.textContent = "Merci de remplir tous les champs.";
    return;
  }
  try {
    const response = await fetch(form.action, {
      method: "POST",
      body: new FormData(form),
    });
    status.textContent = response.ok
      ? "Message envoyé, merci."
      : "L'envoi a échoué, réessayez plus tard.";
  } catch {
    status.textContent = "Connexion impossible, réessayez plus tard.";
  }
});
