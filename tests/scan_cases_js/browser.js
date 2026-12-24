// Runs in the page.
const params = new URLSearchParams(location.search);

function showName() {
  const name = params.get('name');
  document.getElementById('greeting').innerHTML = 'Hi ' + name;  // expect: CWE-79
  document.getElementById('plain').textContent = 'Hi ' + name;
}

function goBack() {
  const target = location.hash.slice(1);
  window.location.href = target;  // expect: CWE-601
  window.location.href = '/home#' + target;
}

window.addEventListener('message', (event) => {
  document.body.insertAdjacentHTML('beforeend', event.data.html);  // expect: CWE-79
});

function render(item) {
  const safe = DOMPurify.sanitize(item);
  document.querySelector('#out').innerHTML = safe;
}

render(location.search);
document.write('<p>' + document.referrer + '</p>');  // expect: CWE-79
