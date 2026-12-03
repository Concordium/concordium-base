const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { JSDOM } = require("jsdom");

const html = (name) => readFileSync(join(__dirname, "../html", name), "utf8");

function setup(company = false, login = false) {
  const page = html("attribute_form.html")
    .replace("$attribute_fields$", () =>
      html(company ? "company_attributes.html" : "personal_attributes.html"),
    )
    .replaceAll("$country_options$", () => html("country_options.html"))
    .replace("$login_fields$", () => (login ? html("login.html") : ""));
  const dom = new JSDOM(page, { runScripts: "outside-only" });
  const { window } = dom;
  window.TextEncoder = TextEncoder;
  // Reproducible coverage of random-data combinations.
  let seed = 42;
  window.Math.random = () => {
    seed = (1664525 * seed + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  window.eval(html("form.js"));
  const form = window.document.querySelector("form");
  const controls = form.elements;
  const input = (name, value) => {
    controls[name].value = value;
    controls[name].dispatchEvent(new window.Event("input", { bubbles: true }));
  };
  const randomize = () => window.document.querySelector("#randomize").click();
  const submit = () => {
    window.dispatchEvent(new window.Event("pageshow"));
    const event = new window.Event("submit", { bubbles: true, cancelable: true });
    return form.dispatchEvent(event);
  };
  return { window, form, controls, input, randomize, submit };
}

test("personal fields start empty and the five mandatory attributes are required", () => {
  const { form, controls } = setup();
  for (const name of ["firstName", "lastName", "dob", "idDocType", "countryOfResidence"]) {
    assert.equal(controls[name].value, "", name);
    assert.equal(controls[name].required, true, name);
  }
  assert.equal(form.querySelectorAll('[data-section="identity"] .fields [name][required]').length, 5);
});

test("company name, country and business number are required, while LEI is optional", () => {
  const { form, controls } = setup(true);
  for (const name of ["legalName", "legalCountry", "businessNumber"]) {
    assert.equal(controls[name].value, "", name);
    assert.equal(controls[name].required, true, name);
    assert.equal(controls[name].getAttribute("placeholder"), null, name);
  }
  assert.equal(controls.lei.required, false);
  assert.equal(form.querySelectorAll('[data-section="identity"] .fields [name][required]').length, 3);
});

test("missing or whitespace-only required personal attributes block submission", () => {
  const { controls, input, randomize, submit } = setup();
  for (const name of ["firstName", "lastName", "dob", "idDocType", "countryOfResidence"]) {
    randomize();
    input(name, "");
    assert.equal(submit(), false, name);
    assert.equal(controls[name].getAttribute("aria-invalid"), "true", name);
  }
  for (const name of ["firstName", "lastName"]) {
    randomize();
    input(name, "   ");
    assert.equal(submit(), false, name);
  }
});

test("optional empty text inputs have placeholders, not default values", () => {
  for (const company of [false, true]) {
    const { form } = setup(company);
    const controls = form.querySelectorAll(
      '[data-section="identity"] input[type="text"]:not([required])',
    );
    assert.equal(controls.length, company ? 2 : 3);
    for (const control of controls) {
      assert.equal(control.placeholder, "Optional", control.name);
      assert.equal(control.value, "", control.name);
    }
  }
});

test("only optional dropdowns and dates have optional labels; text inputs use placeholders", () => {
  for (const company of [false, true]) {
    const { form } = setup(company);
    for (const control of form.querySelectorAll(
      '[data-section="identity"] > .fields [name]',
    )) {
      const label = form.querySelector(`label[for="${control.id}"]`);
      const optionalLabel = !control.required && (control.tagName === "SELECT" || control.type === "date");
      assert.equal(label.textContent.includes("(optional)"), optionalLabel, control.name);
      assert.equal(label.textContent.includes("(required)"), false, control.name);
    }
  }
});

test("either personal identifier suffices, whitespace does not, and errors clear together", () => {
  const { window, controls, input, randomize, submit } = setup();
  randomize();
  input("idDocNo", "");
  input("nationalIdNo", "  ");
  assert.equal(submit(), false);
  assert.equal(window.document.activeElement, controls.idDocNo);
  for (const name of ["idDocNo", "nationalIdNo"]) {
    assert.equal(controls[name].validity.valid, false);
    assert.equal(window.document.getElementById(`${name}-error`).hidden, false);
  }
  input("nationalIdNo", "N-1234");
  assert.equal(controls.idDocNo.validity.valid, true);
  assert.equal(submit(), true);
  input("nationalIdNo", "");
  input("idDocNo", "D-1234");
  assert.equal(submit(), true);
  input("nationalIdNo", "N-1234");
  assert.equal(submit(), true);
});

test("byte limits accept 31 bytes and reject multibyte overflow without truncating", () => {
  const { controls, input, randomize, submit } = setup();
  randomize();
  for (const value of ["a".repeat(31), "é".repeat(15) + "a", "😀".repeat(7) + "abc"]) {
    input("firstName", value);
    assert.equal(submit(), true, value);
  }
  for (const value of ["a".repeat(32), "é".repeat(16), "😀".repeat(8)]) {
    input("firstName", value);
    assert.equal(submit(), false, value);
    assert.match(controls.firstName.validationMessage, /31 UTF-8 bytes/);
    assert.equal(controls.firstName.value, value);
  }
  input("firstName", "Mira");
  input("taxIdNo", "a".repeat(32));
  assert.equal(submit(), false, "optional attributes also have a byte limit");
  input("taxIdNo", "");
  assert.equal(submit(), true);
});

test("inline errors appear on blur and clear while typing", () => {
  const { window, controls, input } = setup();
  const error = window.document.getElementById("firstName-error");
  assert.equal(error.hidden, true);
  controls.firstName.dispatchEvent(new window.Event("focusout", { bubbles: true }));
  assert.equal(error.hidden, false);
  assert.equal(controls.firstName.getAttribute("aria-invalid"), "true");
  input("firstName", "Mira");
  assert.equal(error.hidden, true);
  assert.equal(controls.firstName.getAttribute("aria-invalid"), "false");
});

test("blank optional attributes submit empty without changing nonblank personal values or credentials", () => {
  const { window, form, input, randomize, submit } = setup(false, true);
  randomize();
  input("username", " user ");
  input("password", " password ");
  input("nationalIdNo", "");
  input("taxIdNo", " \t\u00a0".repeat(20));
  input("idDocNo", " DOC-123 ");
  assert.equal(submit(), true, "blank optional values do not exceed the byte limit");
  const data = new window.FormData(form);
  const event = new window.Event("formdata");
  event.formData = data;
  form.dispatchEvent(event);
  assert.equal(data.get("nationalIdNo"), "");
  assert.equal(data.get("taxIdNo"), "");
  assert.equal(data.get("idDocNo"), " DOC-123 ");
  assert.equal(data.get("username"), " user ");
  assert.equal(data.get("password"), " password ");
});

test("company rules and byte checks remain composed", () => {
  const { controls, input, randomize, submit } = setup(true);
  randomize();
  const validLei = controls.lei.value;
  input("legalName", " ");
  assert.equal(submit(), false);
  input("legalName", "a".repeat(32));
  assert.equal(submit(), false);
  input("legalName", "Test Company");
  input("businessNumber", "");
  input("lei", ` ${validLei.toLowerCase()} `);
  assert.equal(submit(), false, "an LEI does not replace the required business number");
  assert.equal(controls.lei.value, validLei, "LEIs are trimmed and uppercased");
  input("businessNumber", "   ");
  assert.equal(submit(), false, "a whitespace-only business number is missing even with a valid LEI");
  input("businessNumber", "B-1234");
  assert.equal(submit(), true);
  input("lei", "");
  assert.equal(submit(), true, "LEI is optional when the mandatory attributes are present");
  input("businessNumber", "");
  assert.equal(submit(), false, "business number is required without an LEI too");
  input("businessNumber", "a".repeat(32));
  assert.equal(submit(), false);
  input("businessNumber", "B-1234");
  assert.equal(submit(), true);
  input("lei", "12340012345678901200");
  assert.equal(submit(), false, "bad checksum still fails with a business number");
  assert.match(controls.lei.validationMessage, /valid LEI/);
  input("lei", "");
  input("legalCountry", "");
  assert.equal(submit(), false);
  input("legalCountry", "DK");
  assert.equal(submit(), true);
});

test("random personal values are valid and names match conventional sex associations", () => {
  const { controls, randomize, submit } = setup();
  const male = new Set(["Soren", "Ravi", "Erik", "Lars"]);
  const female = new Set(["Mira", "Anika", "Elin", "Leona"]);
  const seen = new Set();
  for (let i = 0; i < 300; i++) {
    randomize();
    const sex = controls.sex.value;
    seen.add(sex);
    const names = sex === "1" ? male : sex === "2" ? female : new Set([...male, ...female]);
    assert.ok(names.has(controls.firstName.value), `${sex}: ${controls.firstName.value}`);
    assert.equal(submit(), true);
  }
  assert.deepEqual([...seen].sort(), ["0", "1", "2", "9"]);
});

test("sex associations do not restrict manually entered names", () => {
  const { input, randomize, submit } = setup();
  randomize();
  input("sex", "1");
  input("firstName", "Elin");
  assert.equal(submit(), true);
});

test("random company values always fit the byte limit and validate", () => {
  const { form, randomize, submit } = setup(true);
  for (let i = 0; i < 300; i++) {
    randomize();
    for (const control of form.querySelectorAll('[data-section="identity"] .fields [name]')) {
      assert.ok(new TextEncoder().encode(control.value).length <= 31, control.value);
    }
    assert.equal(submit(), true);
  }
});

test("credentials and metadata are not constrained to 31 bytes; randomization preserves expiry/login", () => {
  const { window, controls, input, randomize, submit } = setup(false, true);
  input("username", "u".repeat(40));
  input("password", "p".repeat(40));
  controls.id_cred_pub.value = "a".repeat(64);
  const expiry = controls.expiry.value;
  randomize();
  assert.equal(controls.username.value, "u".repeat(40));
  assert.equal(controls.password.value, "p".repeat(40));
  assert.equal(controls.expiry.value, expiry);
  assert.equal(submit(), true);
  const data = new window.FormData();
  controls.dob.value = "2000-01-02";
  controls.idDocIssuedAt.value = "2020-01-02";
  const event = new window.Event("formdata");
  event.formData = data;
  window.document.querySelector("form").dispatchEvent(event);
  assert.equal(data.get("dob"), "20000102");
  assert.equal(data.get("idDocIssuedAt"), "20200102");
  assert.equal(data.get("expiry"), expiry);
});
