// Arrow keys move within the same column on the current page. The instance ID
// input keeps its native cursor keys, and Tab moves through the whole row.
const list = document.getElementById("tool-list");
list.addEventListener("keydown", event => {
  if (!["ArrowDown", "ArrowUp"].includes(event.key)) return;
  const column = event.target.matches(".tool-expand") ? ".tool-expand" : ".exclude-label input";
  if (!event.target.matches(column)) return;
  event.preventDefault();
  const rows = [...list.querySelectorAll(".tool:not([hidden], .off-page)")];
  const next = rows.indexOf(event.target.closest(".tool")) + (event.key === "ArrowDown" ? 1 : -1);
  rows[next]?.querySelector(column).focus();
});
