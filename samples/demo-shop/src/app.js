import _ from 'lodash';
import moment from 'moment';

const API_KEY = "pk_shop_7f3a9c2e5b8d1f4a6c0e9b2d";
const params = new URLSearchParams(location.search);

// show the search term back to the user
document.getElementById("results").innerHTML = "Résultats pour " + params.get("q");

function subscribe() {
  const email = document.querySelector("input[type=email]").value;
  fetch("http://api.demo-shop.example/subscribe?email=" + email);
}

async function loadPrices(ids) {
  const prices = [];
  for (const id of ids) {
    const res = await fetch(`/api/products/${id}/price`);
    prices.push(await res.json());
  }
  return prices;
}

setInterval(() => fetch("/api/cart").then(r => r.json()).then(updateCart), 1000);

function updateCart(cart) {
  console.log("cart", cart);
  document.title = `(${_.size(cart.items)}) Demo Shop - ${moment().format("HH:mm")}`;
}

const token = Math.random().toString(36);
