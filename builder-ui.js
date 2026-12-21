// Desktop starts in search. Tab follows filters, sort, skip link, rows and exports.
// Shift+Tab reverses. Up/down stay in the same column and stop at either end.
// Native radio arrows wrap. Dialogs focus the close button and return to the opener.
const search = document.querySelector('#search')
const list = document.querySelector('#tool-list')
const sort = document.querySelector('#sort')
const noun = sort.dataset.noun || 'Tool'
let descending = false
sort.onclick = () => {
  descending = !descending
  list.replaceChildren(...Array.from(list.children).reverse())
  sort.textContent = noun + (descending ? ' ↓' : ' ↑')
  sort.ariaLabel = 'Sort ' + noun.toLowerCase() + 's ' + (descending ? 'ascending' : 'descending')
  list.parentElement.scrollTop = 0
}
list.addEventListener('keydown', event => {
  if (!['ArrowDown','ArrowUp'].includes(event.key) || !event.target.matches('.tool-expand,.exclude-label input')) return
  event.preventDefault()
  const rows = [...list.querySelectorAll('.tool:not([hidden])')]
  const next = rows.indexOf(event.target.closest('.tool')) + (event.key === 'ArrowDown' ? 1 : -1)
  rows[next]?.querySelector(event.target.matches('input') ? 'input' : '.tool-expand').focus()
})
const ready = new MutationObserver(() => {
  if (search.closest('[hidden]')) return
  ready.disconnect()
  if (!location.hash && document.activeElement === document.body && matchMedia('(pointer:fine)').matches) search.focus({preventScroll:true})
})
ready.observe(document.querySelector('#editor'), {attributes:true})
