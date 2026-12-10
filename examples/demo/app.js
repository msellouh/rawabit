// Copyright (c) 2026 msellouh
function addItem() {
  const li = document.createElement('li');
  li.textContent = formatItem(nextName());
  document.getElementById('list').appendChild(li);
  save(li.textContent);
}

function nextName() {
  return 'item ' + document.querySelectorAll('li').length;
}

function save(text) {
  fetch('/api', {method: 'POST', body: JSON.stringify({action: 'saveItem', text: text})});
}
