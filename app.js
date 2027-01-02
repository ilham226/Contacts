(() => {
"use strict";

const $ = id => document.getElementById(id);

const DATA_KEY = "carnet_secure_v2_data";
const META_KEY = "carnet_secure_v2_meta";
const ITERATIONS = 600000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let contacts = [];
let groups = [];
let cryptoKey = null;
let editingId = null;
let lockTimer = null;
let selectedPhotos = [];
let failedAttempts = 0;
let nextAttempt = 0;

function message(id, value) {
  $(id).textContent = value || "";
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function toBase64(bytes) {
  let binary = "";
  bytes.forEach(b => binary += String.fromCharCode(b));
  return btoa(binary);
}

function fromBase64(value) {
  if (typeof value !== "string" || value.length > 30000000) {
    throw new Error("Données invalides.");
  }
  const binary = atob(value);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function validPassword(password) {
  return typeof password === "string" &&
    password.length >= 12 &&
    password.length <= 256;
}

/* CHIFFREMENT */

async function deriveKey(password, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: ITERATIONS,
      hash: "SHA-256"
    },
    material,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptData(data, key) {
  const iv = randomBytes(12);

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(JSON.stringify(data))
  );

  return {
    version: 2,
    iv: toBase64(iv),
    data: toBase64(new Uint8Array(encrypted))
  };
}

async function decryptData(payload, key) {
  if (!payload || payload.version !== 2) {
    throw new Error("Format incorrect.");
  }

  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64(payload.iv)
    },
    key,
    fromBase64(payload.data)
  );

  return JSON.parse(decoder.decode(decrypted));
}

async function saveEncrypted() {
  if (!cryptoKey) throw new Error("Coffre verrouillé.");

  const encrypted = await encryptData(
    { contacts, groups },
    cryptoKey
  );

  localStorage.setItem(DATA_KEY, JSON.stringify(encrypted));
}

/* VALIDATION DES DONNÉES */

function cleanDataset(data) {
  if (
    !data ||
    !Array.isArray(data.contacts) ||
    !Array.isArray(data.groups) ||
    data.contacts.length > 5000 ||
    data.groups.length > 300
  ) {
    throw new Error("Structure de données incorrecte.");
  }

  const safeGroups = data.groups.map(group => {
    if (!group || typeof group !== "object") {
      throw new Error("Groupe invalide.");
    }

    return {
      id: String(group.id || crypto.randomUUID()).slice(0, 80),
      name: String(group.name || "").trim().slice(0, 80)
    };
  }).filter(group => group.name);

  const safeContacts = data.contacts.map(contact => {
    if (!contact || typeof contact !== "object") {
      throw new Error("Contact invalide.");
    }

    const name = String(contact.name || "").trim();

    if (!name || name.length > 100) {
      throw new Error("Nom de contact invalide.");
    }

    const numbers = Array.isArray(contact.numbers)
      ? contact.numbers.slice(0, 20).map(number => {
          const value = String(number.value || "").trim();

          if (value.length > 40) {
            throw new Error("Numéro trop long.");
          }

          const allowed = [
            "Personnel",
            "Professionnel",
            "WhatsApp",
            "Domicile",
            "Autre"
          ];

          return {
            label: allowed.includes(number.label)
              ? number.label : "Autre",
            value
          };
        }).filter(number => number.value)
      : [];

    const photos = Array.isArray(contact.photos)
      ? contact.photos.slice(0, 5).map(photo => {
          if (
            typeof photo !== "string" ||
            photo.length > 1500000 ||
            !/^data:image\/(jpeg|png|webp);base64,/i.test(photo)
          ) {
            throw new Error("Photo invalide.");
          }
          return photo;
        })
      : [];

    return {
      id: String(contact.id || crypto.randomUUID()).slice(0, 80),
      name,
      numbers,
      quality: String(contact.quality || "").slice(0, 100),
      remarks: String(contact.remarks || "").slice(0, 1000),
      groupIds: Array.isArray(contact.groupIds)
        ? contact.groupIds.slice(0, 20).map(String)
        : [],
      photos
    };
  });

  return {
    contacts: safeContacts,
    groups: safeGroups
  };
}

/* VERROUILLAGE */

function resetTimer() {
  clearTimeout(lockTimer);

  if (cryptoKey) {
    lockTimer = setTimeout(lockApp, 60000);
  }
}

function lockApp() {
  clearTimeout(lockTimer);

  cryptoKey = null;
  contacts = [];
  groups = [];
  selectedPhotos = [];
  editingId = null;

  $("application").hidden = true;
  $("auth").hidden = false;

  $("authTitle").textContent = "Coffre-fort verrouillé";
  $("authInfo").textContent =
    "Saisissez votre phrase secrète pour accéder à vos contacts.";

  $("authButton").textContent = "Déverrouiller";
  $("masterPassword").value = "";

  $("contactList").replaceChildren();
  $("numbers").replaceChildren();
  $("photoPreview").replaceChildren();

  $("name").value = "";
  $("quality").value = "";
  $("remarks").value = "";
  $("groups").value = "";
}

function showApplication() {
  $("auth").hidden = true;
  $("application").hidden = false;

  clearForm();
  renderContacts();
  resetTimer();
}

/* NUMÉROS */

function addNumberRow(label = "Personnel", value = "") {
  const row = document.createElement("div");
  row.className = "number-row";

  const select = document.createElement("select");

  [
    "Personnel",
    "Professionnel",
    "WhatsApp",
    "Domicile",
    "Autre"
  ].forEach(type => {
    const option = document.createElement("option");
    option.value = type;
    option.textContent = type;
    select.append(option);
  });

  select.value = label;

  const input = document.createElement("input");
  input.type = "tel";
  input.maxLength = 40;
  input.placeholder = "Numéro";
  input.value = value;

  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "secondary";
  remove.textContent = "Retirer";

  remove.addEventListener("click", () => row.remove());

  row.append(select, input, remove);
  $("numbers").append(row);
}

/* PHOTOS */

function showPhotos() {
  const container = $("photoPreview");
  container.replaceChildren();

  selectedPhotos.forEach((photo, index) => {
    const item = document.createElement("div");
    item.className = "photo-item";

    const img = document.createElement("img");
    img.src = photo;
    img.alt = "Photo du contact";

    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "secondary";
    remove.textContent = "Supprimer";

    remove.addEventListener("click", () => {
      selectedPhotos.splice(index, 1);
      showPhotos();
    });

    item.append(img, remove);
    container.append(item);
  });
}

async function readPhoto(file) {
  if (!file) return null;

  const allowed = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  if (!allowed.includes(file.type)) {
    throw new Error("Format photo non accepté.");
  }

  if (file.size > 1024 * 1024) {
    throw new Error("Chaque photo doit faire moins de 1 Mo.");
  }

  return new Promise((resolve, reject) => {
    const reader = new FileReader();

    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("Lecture impossible."));

    reader.readAsDataURL(file);
  });
}

async function addSelectedPhotos(files) {
  try {
    for (const file of files) {
      if (selectedPhotos.length >= 5) {
        throw new Error("Maximum 5 photos par contact.");
      }

      const photo = await readPhoto(file);
      if (photo) selectedPhotos.push(photo);
    }

    showPhotos();
    message("formMessage", "");
  } catch (error) {
    message("formMessage", error.message);
  }
}

/* FORMULAIRE */

function clearForm() {
  editingId = null;

  $("formTitle").textContent = "Ajouter un contact";
  $("name").value = "";
  $("quality").value = "";
  $("remarks").value = "";
  $("groups").value = "";

  $("numbers").replaceChildren();
  addNumberRow();

  selectedPhotos = [];
  showPhotos();

  $("photos").value = "";
  $("cancelEdit").hidden = true;

  message("formMessage", "");
}

function normalize(value) {
  return String(value || "")
    .toLocaleLowerCase("fr")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/ph/g, "f")
    .replace(/y/g, "i")
    .replace(/[^a-z0-9]/g, "");
}

function duplicateExists(name, numbers) {
  const normalizedName = normalize(name);
  const phoneValues = numbers.map(n =>
    n.value.replace(/\D/g, "")
  ).filter(Boolean);

  return contacts.some(contact => {
    if (contact.id === editingId) return false;

    const sameName = normalize(contact.name) === normalizedName;

    const samePhone = phoneValues.some(phone =>
      contact.numbers.some(n =>
        n.value.replace(/\D/g, "") === phone
      )
    );

    return sameName || samePhone;
  });
}

async function saveContact() {
  const name = $("name").value.trim();

  if (!name) {
    message("formMessage", "Veuillez saisir un nom.");
    return;
  }

  const numbers = [...$("numbers").children]
    .map(row => ({
      label: row.children[0].value,
      value: row.children[1].value.trim()
    }))
    .filter(number => number.value);

  if (duplicateExists(name, numbers)) {
    if (!confirm("Un contact avec un nom ou un numéro similaire existe déjà. Continuer ?")) {
      return;
    }
  }

  const groupNames = $("groups").value
    .split(",")
    .map(name => name.trim())
    .filter(Boolean);

  const nextGroups = [...groups];
  const groupIds = [];

  groupNames.forEach(name => {
    let group = nextGroups.find(g =>
      normalize(g.name) === normalize(name)
    );

    if (!group) {
      group = {
        id: crypto.randomUUID(),
        name: name.slice(0, 80)
      };
      nextGroups.push(group);
    }

    groupIds.push(group.id);
  });

  const contact = {
    id: editingId || crypto.randomUUID(),
    name: name.slice(0, 100),
    numbers,
    quality: $("quality").value.trim().slice(0, 100),
    remarks: $("remarks").value.trim().slice(0, 1000),
    groupIds,
    photos: [...selectedPhotos]
  };

  const oldContacts = contacts;
  const oldGroups = groups;

  const index = contacts.findIndex(c => c.id === contact.id);

  contacts = index >= 0
    ? contacts.map(c => c.id === contact.id ? contact : c)
    : [...contacts, contact];

  groups = nextGroups;

  try {
    await saveEncrypted();
    clearForm();
    renderContacts();
  } catch (error) {
    contacts = oldContacts;
    groups = oldGroups;
    message("formMessage", "Erreur lors de l'enregistrement.");
  }
}

/* AFFICHAGE */

function renderContacts() {
  const query = normalize($("search").value);
  const list = $("contactList");

  list.replaceChildren();

  const direction = $("sort").value === "asc" ? 1 : -1;

  const sorted = [...contacts].sort((a, b) =>
    a.name.localeCompare(b.name, "fr", {sensitivity:"base"}) * direction
  );

  const filtered = sorted.filter(contact => {
    const content = [
      contact.name,
      contact.quality,
      contact.remarks,
      ...contact.numbers.map(n => n.value),
      ...contact.numbers.map(n => n.label),
      ...contact.groupIds.map(id =>
        groups.find(g => g.id === id)?.name || ""
      )
    ].join(" ");

    return normalize(content).includes(query);
  });

  $("count").textContent = filtered.length + " contact(s)";

  filtered.forEach(contact => {
    const item = document.createElement("li");
    item.className = "contact";

    const title = document.createElement("strong");
    title.textContent = contact.name;
    item.append(title);

    contact.numbers.forEach(number => {
      const p = document.createElement("p");
      p.textContent = number.label + " : " + number.value;
      item.append(p);
    });

    if (contact.quality) {
      const p = document.createElement("p");
      p.className = "meta";
      p.textContent = "Qualité : " + contact.quality;
      item.append(p);
    }

    if (contact.remarks) {
      const p = document.createElement("p");
      p.className = "meta";
      p.textContent = contact.remarks;
      item.append(p);
    }

    const groupNames = contact.groupIds
      .map(id => groups.find(g => g.id === id)?.name)
      .filter(Boolean);

    if (groupNames.length) {
      const p = document.createElement("p");
      p.className = "meta";
      p.textContent = "Groupes : " + groupNames.join(", ");
      item.append(p);
    }

    if (contact.photos.length) {
      const gallery = document.createElement("div");
      gallery.className = "photo-preview";

      contact.photos.forEach(photo => {
        const img = document.createElement("img");
        img.src = photo;
        img.alt = "Photo du contact";
        gallery.append(img);
      });

      item.append(gallery);
    }

    const actions = document.createElement("div");
    actions.className = "actions";

    const edit = document.createElement("button");
    edit.className = "secondary";
    edit.textContent = "Modifier";
    edit.addEventListener("click", () => editContact(contact.id));

    const remove = document.createElement("button");
    remove.className = "secondary";
    remove.textContent = "Supprimer";
    remove.addEventListener("click", () => deleteContact(contact.id));

    actions.append(edit, remove);
    item.append(actions);

    list.append(item);
  });
}

function editContact(id) {
  const contact = contacts.find(c => c.id === id);
  if (!contact) return;

  editingId = id;

  $("formTitle").textContent = "Modifier le contact";
  $("name").value = contact.name;
  $("quality").value = contact.quality;
  $("remarks").value = contact.remarks;

  $("groups").value = contact.groupIds
    .map(id => groups.find(g => g.id === id)?.name)
    .filter(Boolean)
    .join(", ");

  $("numbers").replaceChildren();

  if (contact.numbers.length) {
    contact.numbers.forEach(number =>
      addNumberRow(number.label, number.value)
    );
  } else {
    addNumberRow();
  }

  selectedPhotos = [...contact.photos];
  showPhotos();

  $("cancelEdit").hidden = false;
  window.scrollTo({top:0, behavior:"smooth"});
}

async function deleteContact(id) {
  if (!confirm("Supprimer définitivement ce contact ?")) return;

  const old = contacts;
  contacts = contacts.filter(c => c.id !== id);

  try {
    await saveEncrypted();
    renderContacts();
  } catch (error) {
    contacts = old;
    message("formMessage", "Suppression impossible.");
  }
}

/* OUVERTURE DU COFFRE */

async function authenticate() {
  const password = $("masterPassword").value;

  if (Date.now() < nextAttempt) {
    message("authMessage", "Veuillez patienter avant de réessayer.");
    return;
  }

  if (!validPassword(password)) {
    message("authMessage", "Utilisez au moins 12 caractères.");
    return;
  }

  $("authButton").disabled = true;
  message("authMessage", "Vérification...");

  try {
    const metaRaw = localStorage.getItem(META_KEY);
    const dataRaw = localStorage.getItem(DATA_KEY);

    if (!metaRaw && !dataRaw) {
      const salt = randomBytes(16);

      cryptoKey = await deriveKey(password, salt);

      localStorage.setItem(META_KEY, JSON.stringify({
        version: 2,
        salt: toBase64(salt),
        iterations: ITERATIONS
      }));

      contacts = [];
      groups = [];

      await saveEncrypted();

    } else {
      if (!metaRaw || !dataRaw) {
        throw new Error("Coffre incomplet.");
      }

      const meta = JSON.parse(metaRaw);

      if (
        meta.version !== 2 ||
        meta.iterations !== ITERATIONS
      ) {
        throw new Error("Version du coffre non reconnue.");
      }

      cryptoKey = await deriveKey(
        password,
        fromBase64(meta.salt)
      );

      const data = await decryptData(
        JSON.parse(dataRaw),
        cryptoKey
      );

      const clean = cleanDataset(data);

      contacts = clean.contacts;
      groups = clean.groups;
    }

    failedAttempts = 0;
    nextAttempt = 0;

    $("masterPassword").value = "";
    message("authMessage", "");

    showApplication();

  } catch (error) {
    cryptoKey = null;
    contacts = [];
    groups = [];

    failedAttempts++;

    nextAttempt = Date.now() +
      Math.min(30000, 1000 * Math.pow(2, Math.min(failedAttempts - 1, 5)));

    message(
      "authMessage",
      "Phrase secrète incorrecte ou coffre endommagé."
    );

  } finally {
    $("authButton").disabled = false;
  }
}

/* SAUVEGARDE CHIFFRÉE */

async function exportBackup() {
  const password = prompt(
    "Choisissez une phrase secrète de sauvegarde (12 caractères minimum)."
  );

  if (password === null) return;

  if (!validPassword(password)) {
    alert("12 caractères minimum.");
    return;
  }

  try {
    const salt = randomBytes(16);
    const key = await deriveKey(password, salt);

    const payload = await encryptData(
      {contacts, groups},
      key
    );

    const backup = {
      format: "carnet-backup-encrypted-v2",
      salt: toBase64(salt),
      iterations: ITERATIONS,
      payload
    };

    const blob = new Blob(
      [JSON.stringify(backup)],
      {type:"application/json"}
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "sauvegarde-carnet-chiffree.json";

    document.body.append(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1500);

  } catch (error) {
    alert("Impossible de créer la sauvegarde.");
  }
}

async function importBackup(file) {
  try {
    if (!file || file.size > 20 * 1024 * 1024) {
      throw new Error("Fichier absent ou trop volumineux.");
    }

    const backup = JSON.parse(await file.text());

    if (
      backup.format !== "carnet-backup-encrypted-v2" ||
      backup.iterations !== ITERATIONS
    ) {
      throw new Error("Format de sauvegarde incompatible.");
    }

    const password = prompt(
      "Saisissez la phrase secrète de cette sauvegarde."
    );

    if (password === null) return;

    if (!validPassword(password)) {
      throw new Error("Phrase secrète invalide.");
    }

    const key = await deriveKey(
      password,
      fromBase64(backup.salt)
    );

    const data = await decryptData(backup.payload, key);
    const clean = cleanDataset(data);

    if (!confirm("Remplacer les contacts actuels par cette sauvegarde ?")) {
      return;
    }

    const oldContacts = contacts;
    const oldGroups = groups;

    contacts = clean.contacts;
    groups = clean.groups;

    try {
      await saveEncrypted();
      renderContacts();
      alert("Sauvegarde importée avec succès.");
    } catch (error) {
      contacts = oldContacts;
      groups = oldGroups;
      throw error;
    }

  } catch (error) {
    alert("Import refusé : " + error.message);
  }
}

/* ÉVÉNEMENTS */

$("authButton").addEventListener("click", authenticate);

$("masterPassword").addEventListener("keydown", event => {
  if (event.key === "Enter") authenticate();
});

$("addNumber").addEventListener("click", () => addNumberRow());

$("saveContact").addEventListener("click", saveContact);

$("cancelEdit").addEventListener("click", clearForm);

$("search").addEventListener("input", renderContacts);

$("sort").addEventListener("change", renderContacts);

$("lockButton").addEventListener("click", lockApp);

$("exportButton").addEventListener("click", exportBackup);

$("importButton").addEventListener("click", () => {
  $("importFile").click();
});

$("importFile").addEventListener("change", event => {
  importBackup(event.target.files[0]);
  event.target.value = "";
});

$("photos").addEventListener("change", event => {
  addSelectedPhotos([...event.target.files]);
  event.target.value = "";
});

["pointerdown", "keydown", "touchstart"].forEach(type => {
  document.addEventListener(type, () => {
    if (cryptoKey) resetTimer();
  }, {passive:true});
});

document.addEventListener("visibilitychange", () => {
  if (document.hidden && cryptoKey) lockApp();
});

window.addEventListener("pagehide", () => {
  if (cryptoKey) lockApp();
});

/* COMPATIBILITÉ */

if (!window.crypto?.subtle || !window.isSecureContext) {
  message(
    "authMessage",
    "Ouvrez l'application dans Safari avec une adresse HTTPS."
  );
  $("authButton").disabled = true;
}

if (
  localStorage.getItem(META_KEY) ||
  localStorage.getItem(DATA_KEY)
) {
  $("authTitle").textContent = "Coffre-fort verrouillé";
  $("authInfo").textContent =
    "Saisissez votre phrase secrète pour accéder à vos contacts.";
  $("authButton").textContent = "Déverrouiller";
}

})();
