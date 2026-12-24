const socket = io();
const log = document.getElementById('log');

socket.on('chat', (msg) => {
  const line = document.createElement('div');
  line.innerHTML = `<b>${msg.user}</b>: ${msg.text}`;  // expect: CWE-79
  log.appendChild(line);
});

socket.on('system', (msg) => {
  const line = document.createElement('div');
  line.textContent = msg.text;
  log.appendChild(line);
});

if (location.hash.startsWith('#run=')) {
  setTimeout(location.hash.slice(5), 100);  // expect: CWE-95
}
