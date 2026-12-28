
// =====================================
// VAULTIFY - SECURE PASSWORD MANAGER
// =====================================

// =====================================
// HTML ELEMENTS
// =====================================

const lockScreen = document.getElementById("lockScreen");
const masterPasswordForm = document.getElementById("masterPasswordForm");

const masterPasswordInput = document.getElementById("masterPassword");
const confirmMasterPassword = document.getElementById("confirmMasterPassword");

const accountNameInput = document.getElementById("userNameInput");
const accountNameGroup = document.getElementById("nameGroup");

const lockTitle = document.getElementById("lockTitle");
const unlockBtn = document.getElementById("unlockBtn");
const lockMessage = document.getElementById("lockMessage");

const passwordModal = document.getElementById("passwordModal");
const passwordForm = document.getElementById("passwordForm");

const websiteInput = document.getElementById("website");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");

const passwordList = document.getElementById("passwordList");
const emptyState = document.getElementById("emptyState");

const totalCount = document.getElementById("totalCount");
const favoriteCount = document.getElementById("favoriteCount");

const searchInput = document.getElementById("searchInput");

const navLinks = document.querySelectorAll(".nav-link");

const pageTitle = document.getElementById("pageTitle");
const pageSubtitle = document.getElementById("pageSubtitle");

const toggleMasterPassword = document.getElementById(
    "toggleMasterPassword"
);
const userNameInput = document.getElementById("userNameInput");

const USER_NAME_KEY = "vaultify_user_name";

// =====================================
// APPLICATION VARIABLES
// =====================================

let passwords = [];
let editIndex = null;
let encryptionKey = null;

const STORAGE_KEY = "vaultify_secure_vault";
const ACCOUNT_NAME_KEY = "vaultify_account_name";

let accountName =
    localStorage.getItem(ACCOUNT_NAME_KEY) || "";


// =====================================
// ENCRYPTION FUNCTIONS
// =====================================

function toBase64(bytes) {

    return btoa(
        String.fromCharCode(...new Uint8Array(bytes))
    );
}

function fromBase64(value) {

    return Uint8Array.from(
        atob(value),
        character => character.charCodeAt(0)
    );
}

async function generateKey(masterPassword, salt) {

    const encoder = new TextEncoder();

    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        encoder.encode(masterPassword),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 310000,
            hash: "SHA-256"
        },
        keyMaterial,
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );
}


// =====================================
// SAVE ENCRYPTED VAULT
// =====================================

async function saveVault() {

    if (!encryptionKey) {
        throw new Error("Vault is locked.");
    }

    const existingVault = JSON.parse(
        localStorage.getItem(STORAGE_KEY)
    );

    if (!existingVault || !existingVault.salt) {
        throw new Error("Vault data missing.");
    }

    const iv = crypto.getRandomValues(
        new Uint8Array(12)
    );

    const encoder = new TextEncoder();

    const encryptedData = await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv: iv
        },
        encryptionKey,
        encoder.encode(JSON.stringify(passwords))
    );

    const vaultData = {
        salt: existingVault.salt,
        iv: toBase64(iv),
        ciphertext: toBase64(encryptedData)
    };

    localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify(vaultData)
    );
}


// =====================================
// LOAD ENCRYPTED VAULT
// =====================================

async function loadVault(masterPassword) {

    const storedData = localStorage.getItem(STORAGE_KEY);

    if (!storedData) {
        throw new Error("Vault not found.");
    }

    const vaultData = JSON.parse(storedData);

    if (
        !vaultData ||
        !vaultData.salt ||
        !vaultData.iv ||
        !vaultData.ciphertext
    ) {
        throw new Error("Vault data incomplete.");
    }

    const salt = fromBase64(vaultData.salt);

    const key = await generateKey(
        masterPassword,
        salt
    );

    const decryptedData = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: fromBase64(vaultData.iv)
        },
        key,
        fromBase64(vaultData.ciphertext)
    );

    const decoder = new TextDecoder();

    const decryptedPasswords = JSON.parse(
        decoder.decode(decryptedData)
    );

    encryptionKey = key;

    passwords = Array.isArray(decryptedPasswords)
        ? decryptedPasswords
        : [];
}


// =====================================
// VAULT STATUS
// =====================================

function checkVaultStatus() {

    const existingVault = localStorage.getItem(STORAGE_KEY);

    if (existingVault) {

        lockTitle.textContent = "Welcome Back!";

        unlockBtn.textContent = "🔓 Unlock My Vault";

        confirmMasterPassword.style.display = "none";
        confirmMasterPassword.required = false;

        if (confirmMasterPassword.previousElementSibling) {
            confirmMasterPassword.previousElementSibling.style.display =
                "none";
        }

        // Ask name only if old account has no saved name
        const needsName =
            !(localStorage.getItem(ACCOUNT_NAME_KEY) || localStorage.getItem(USER_NAME_KEY));

        if (accountNameGroup) {
            accountNameGroup.style.display =
                needsName ? "block" : "none";
        }

        if (accountNameInput) {
            accountNameInput.required = needsName;
        }

    } else {

        lockTitle.textContent = "Create Your Account";

        unlockBtn.textContent = "Create Vault";

        confirmMasterPassword.style.display = "block";
        confirmMasterPassword.required = true;

        if (confirmMasterPassword.previousElementSibling) {
            confirmMasterPassword.previousElementSibling.style.display =
                "block";
        }

        if (accountNameGroup) {
            accountNameGroup.style.display = "block";
        }

        if (accountNameInput) {
            accountNameInput.required = true;
        }
    }
}


// =====================================
// MASTER PASSWORD LOGIN / CREATE VAULT
// =====================================

masterPasswordForm.addEventListener(
    "submit",
    async function(event) {

        event.preventDefault();

        const masterPassword = masterPasswordInput.value;

        const confirmPassword =
            confirmMasterPassword.value;

        lockMessage.style.color = "red";
        lockMessage.textContent = "";

        unlockBtn.disabled = true;
        unlockBtn.textContent = "Please wait...";

        try {

            // =================================
            // FIRST TIME - CREATE NEW VAULT
            // =================================

            if (!localStorage.getItem(STORAGE_KEY)) {

                const enteredName = accountNameInput
                    ? accountNameInput.value.trim()
                    : "";

                if (!enteredName) {
                    throw new Error("Please enter your name.");
                }

                if (masterPassword.length < 8) {
                    throw new Error(
                        "Master password must contain at least 8 characters."
                    );
                }

                if (masterPassword !== confirmPassword) {
                    throw new Error(
                        "Master passwords do not match."
                    );
                }

                accountName = enteredName;

                const salt = crypto.getRandomValues(
                    new Uint8Array(16)
                );

                encryptionKey = await generateKey(
                    masterPassword,
                    salt
                );

                passwords = [];

                // Save account name
                localStorage.setItem(ACCOUNT_NAME_KEY, accountName);
                localStorage.setItem(USER_NAME_KEY, accountName);

                // Initialize vault
                localStorage.setItem(
                    STORAGE_KEY,
                    JSON.stringify({
                        salt: toBase64(salt),
                        iv: "",
                        ciphertext: ""
                    })
                );

                await saveVault();

            } else {

                // =================================
                // EXISTING USER - UNLOCK VAULT
                // =================================

                await loadVault(masterPassword);

                accountName =
                    localStorage.getItem(ACCOUNT_NAME_KEY) ||
                    localStorage.getItem(USER_NAME_KEY) || "";

                // Old account without a saved name
                if (!accountName) {

                    const enteredName = accountNameInput
                        ? accountNameInput.value.trim()
                        : "";

                    if (!enteredName) {

                        encryptionKey = null;
                        passwords = [];

                        throw new Error(
                            "Please enter your name."
                        );
                    }

                    accountName = enteredName;

                    localStorage.setItem(ACCOUNT_NAME_KEY, accountName);
                    localStorage.setItem(USER_NAME_KEY, accountName);
                }
            }

            // Update profile and open dashboard
            updateAccountDetails();

            openVault();

        } catch (error) {

            console.error("Vault login error:", error);

            encryptionKey = null;
            passwords = [];

            lockMessage.textContent =
                error.message === "The operation failed for an operation-specific reason"
                    ? "Incorrect master password."
                    : error.message || "Unable to open vault.";

        } finally {

            unlockBtn.disabled = false;

            checkVaultStatus();
        }
    }
);


// =====================================
// UPDATE ACCOUNT DETAILS
// =====================================

function updateAccountDetails() {

    const welcomeUserName =
        document.getElementById("welcomeHeading");

    const sidebarUserName =
        document.getElementById("sidebarUserName");

    const settingsUserName =
        document.getElementById("settingsUserName");

    const userAvatar =
        document.getElementById("sidebarUserAvatar");

    const displayName = accountName || "User";

    if (welcomeUserName) {

        welcomeUserName.textContent =
            `Welcome back, ${displayName}! 👋`;
    }

    if (sidebarUserName) {

        sidebarUserName.textContent = displayName;
    }

    if (settingsUserName) {

        settingsUserName.textContent = displayName;
    }

    if (userAvatar) {

        userAvatar.textContent =
            displayName.charAt(0).toUpperCase();
    }
}


// =====================================
// OPEN VAULT
// =====================================

function openVault() {

    lockScreen.style.display = "none";

    masterPasswordInput.value = "";
    confirmMasterPassword.value = "";

    if (accountNameInput) {
        accountNameInput.value = "";
    }

    lockMessage.textContent = "";

    updateAccountDetails();

    showPage("dashboardPage");
}


// =====================================
// PAGE NAVIGATION
// =====================================

const pageDetails = {

    dashboardPage: {
        title: "Dashboard",
        subtitle: "Welcome to your secure password vault."
    },

    passwordsPage: {
        title: "My Passwords",
        subtitle: "Manage all your saved passwords."
    },

    favoritesPage: {
        title: "Favorites",
        subtitle: "Your favorite saved credentials."
    },

    settingsPage: {
        title: "Settings",
        subtitle: "Manage your Vaultify account."
    }
};

function showPage(pageId) {

    if (!pageDetails[pageId]) return;

    document.querySelectorAll(".page-section").forEach(page => {

        page.hidden = page.id !== pageId;
    });

    navLinks.forEach(link => {

        link.classList.toggle(
            "active",
            link.dataset.page === pageId
        );
    });

    if (pageTitle) {
        pageTitle.textContent =
            pageDetails[pageId].title;
    }

    if (pageSubtitle) {
        pageSubtitle.textContent =
            pageDetails[pageId].subtitle;
    }

    const addBtn = document.getElementById("addBtn");

    if (addBtn) {

        addBtn.style.display =
            pageId === "passwordsPage" ? "" : "none";
    }

    if (pageId === "dashboardPage") {
        updateDashboard();
    }

    if (pageId === "passwordsPage") {
        displayPasswords();
    }

    if (pageId === "favoritesPage") {
        displayFavorites();
    }
}

navLinks.forEach(link => {

    link.addEventListener("click", function(event) {

        event.preventDefault();

        showPage(this.dataset.page);
    });
});


// =====================================
// PASSWORD MODAL
// =====================================

const addBtn = document.getElementById("addBtn");

const emptyAddBtn =
    document.getElementById("emptyAddBtn");

const closeModalBtn =
    document.getElementById("closeModal");

const cancelBtn =
    document.getElementById("cancelBtn");

if (addBtn) {
    addBtn.addEventListener("click", openModal);
}

if (emptyAddBtn) {
    emptyAddBtn.addEventListener("click", openModal);
}

if (closeModalBtn) {
    closeModalBtn.addEventListener("click", closeModal);
}

if (cancelBtn) {
    cancelBtn.addEventListener("click", closeModal);
}

function openModal() {

    passwordModal.style.display = "flex";

    passwordForm.reset();

    editIndex = null;

    document.getElementById("modalTitle").textContent =
        "Add New Password";
}

function closeModal() {

    passwordModal.style.display = "none";

    passwordForm.reset();

    editIndex = null;
}


// =====================================
// ADD AND EDIT PASSWORD
// =====================================

passwordForm.addEventListener(
    "submit",
    async function(event) {

        event.preventDefault();

        const website = websiteInput.value.trim();
        const username = usernameInput.value.trim();
        const password = passwordInput.value;

        if (!website || !username || !password) {

            alert("Please fill all fields.");

            return;
        }

        const passwordData = {

            website: website,
            username: username,
            password: password,

            favorite: editIndex !== null
                ? passwords[editIndex].favorite
                : false
        };

        if (editIndex !== null) {

            passwords[editIndex] = passwordData;

        } else {

            passwords.push(passwordData);
        }

        try {

            await saveVault();

            closeModal();

            refreshPasswordViews();

            showPage("passwordsPage");

        } catch (error) {

            console.error(error);

            alert(
                "Could not save password. Please unlock vault again."
            );
        }
    }
);


// =====================================
// DISPLAY PASSWORDS
// =====================================

function displayPasswords() {

    if (!passwordList || !emptyState) return;

    passwordList.innerHTML = "";

    if (totalCount) {
        totalCount.textContent = passwords.length;
    }

    if (favoriteCount) {

        favoriteCount.textContent =
            passwords.filter(item => item.favorite).length;
    }

    emptyState.style.display =
        passwords.length === 0 ? "block" : "none";

    passwords.forEach(function(item, index) {

        const row = document.createElement("tr");

        row.innerHTML = `

            <td>${escapeHTML(item.website)}</td>

            <td>${escapeHTML(item.username)}</td>

            <td>
                <span id="password-${index}">••••••••</span>

                <button type="button"
                    onclick="togglePassword(${index})">
                    👁
                </button>
            </td>

            <td>

                <button type="button"
                    onclick="copyPassword(${index})">
                    📋
                </button>

                <button type="button"
                    onclick="editPassword(${index})">
                    ✏️
                </button>

                <button type="button"
                    onclick="toggleFavorite(${index})">
                    ${item.favorite ? "⭐" : "☆"}
                </button>

                <button type="button"
                    onclick="deletePassword(${index})">
                    🗑️
                </button>

            </td>
        `;

        passwordList.appendChild(row);
    });

    if (searchInput) {

        searchInput.dispatchEvent(
            new Event("input")
        );
    }
}


// =====================================
// HTML SECURITY
// =====================================

function escapeHTML(value) {

    return String(value).replace(
        /[&<>"']/g,
        function(character) {

            const entities = {

                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#039;"
            };

            return entities[character];
        }
    );
}


// =====================================
// SHOW / HIDE PASSWORD
// =====================================

function togglePassword(index) {

    const passwordElement =
        document.getElementById(`password-${index}`);

    if (!passwordElement || !passwords[index]) return;

    passwordElement.textContent =
        passwordElement.textContent === "••••••••"
            ? passwords[index].password
            : "••••••••";
}


// =====================================
// COPY PASSWORD
// =====================================

async function copyPassword(index) {

    if (!passwords[index]) return;

    try {

        await navigator.clipboard.writeText(
            passwords[index].password
        );

        alert("Password copied successfully!");

    } catch (error) {

        alert(
            "Clipboard access failed. Use localhost or HTTPS."
        );
    }
}


// =====================================
// EDIT PASSWORD
// =====================================

function editPassword(index) {

    if (!passwords[index]) return;

    editIndex = index;

    websiteInput.value = passwords[index].website;

    usernameInput.value = passwords[index].username;

    passwordInput.value = passwords[index].password;

    document.getElementById("modalTitle").textContent =
        "Edit Password";

    passwordModal.style.display = "flex";
}


// =====================================
// DELETE PASSWORD
// =====================================

async function deletePassword(index) {

    if (!passwords[index]) return;

    const confirmDelete = confirm(
        "Are you sure you want to delete this password?"
    );

    if (!confirmDelete) return;

    const previousPasswords = [...passwords];
    passwords.splice(index, 1);

    try {
        await saveVault();
        refreshPasswordViews();
    } catch (error) {
        passwords = previousPasswords;
        console.error(error);
        alert("Could not update vault. Please try again.");
        refreshPasswordViews();
    }
}


// =====================================
// FAVORITE PASSWORD
// =====================================

async function toggleFavorite(index) {

    if (!passwords[index]) return;

    passwords[index].favorite = !passwords[index].favorite;

    try {
        await saveVault();
        refreshPasswordViews();
    } catch (error) {
        passwords[index].favorite = !passwords[index].favorite;
        console.error(error);
        alert("Could not update vault. Please try again.");
        refreshPasswordViews();
    }
}


// =====================================
// SEARCH PASSWORD
// =====================================

if (searchInput && passwordList) {

    searchInput.addEventListener("input", function() {

        const searchText =
            searchInput.value.toLowerCase();

        const rows =
            passwordList.querySelectorAll("tr");

        rows.forEach(function(row) {

            row.style.display =
                row.textContent.toLowerCase().includes(searchText)
                    ? ""
                    : "none";
        });
    });
}


// =====================================
// DASHBOARD - COUNTS ONLY (PASSWORD ROWS ARE SHOWN ONLY IN MY PASSWORDS)
// =====================================

function updateDashboard() {

    const total =
        document.getElementById("dashboardTotal");

    const favorites =
        document.getElementById("dashboardFavorites");

    if (total) {

        total.textContent = passwords.length;
    }

    if (favorites) {

        favorites.textContent =
            passwords.filter(item => item.favorite).length;
    }
}


// =====================================
// FAVORITES PAGE
// =====================================

function displayFavorites() {

    const favoriteList =
        document.getElementById("favoritePasswordList");

    const favoriteEmpty =
        document.getElementById("favoriteEmpty");

    if (!favoriteList || !favoriteEmpty) return;

    favoriteList.innerHTML = "";

    const favorites = passwords
        .map((item, index) => ({
            ...item,
            originalIndex: index
        }))
        .filter(item => item.favorite);

    favoriteEmpty.style.display =
        favorites.length === 0 ? "block" : "none";

    favorites.forEach(item => {

        const index = item.originalIndex;

        const row = document.createElement("tr");

        const websiteCell = document.createElement("td");

        websiteCell.textContent = item.website;

        const usernameCell = document.createElement("td");

        usernameCell.textContent = item.username;

        const passwordCell = document.createElement("td");

        const maskedPassword = document.createElement("span");

        maskedPassword.textContent = "••••••••";

        const eyeButton = document.createElement("button");

        eyeButton.type = "button";
        eyeButton.textContent = "👁";

        eyeButton.addEventListener("click", () => {

            maskedPassword.textContent =
                maskedPassword.textContent === "••••••••"
                    ? item.password
                    : "••••••••";
        });

        passwordCell.append(
            maskedPassword,
            eyeButton
        );

        const actionCell = document.createElement("td");

        const removeButton = document.createElement("button");

        removeButton.type = "button";
        removeButton.textContent = "☆ Remove Favorite";

        removeButton.addEventListener("click", () => {

            toggleFavorite(index);
        });

        actionCell.appendChild(removeButton);

        row.append(
            websiteCell,
            usernameCell,
            passwordCell,
            actionCell
        );

        favoriteList.appendChild(row);
    });
}


// =====================================
// REFRESH PASSWORD VIEWS
// =====================================

function refreshPasswordViews() {

    updateDashboard();

    const visiblePage =
        document.querySelector(
            ".page-section:not([hidden])"
        );

    if (visiblePage && visiblePage.id === "passwordsPage") {

        displayPasswords();
    }

    if (visiblePage && visiblePage.id === "favoritesPage") {

        displayFavorites();
    }
}


// =====================================
// LOCK VAULT
// =====================================

function lockVault() {

    passwords = [];

    encryptionKey = null;

    editIndex = null;

    passwordForm.reset();

    passwordModal.style.display = "none";

    masterPasswordInput.value = "";

    confirmMasterPassword.value = "";

    if (accountNameInput) {
        accountNameInput.value = "";
    }

    lockMessage.textContent = "";

    checkVaultStatus();

    lockScreen.style.display = "flex";

    if (passwordList) {
        passwordList.innerHTML = "";
    }

    if (searchInput) {
        searchInput.value = "";
    }

    if (emptyState) {
        emptyState.style.display = "block";
    }

    updateDashboard();

    displayFavorites();
}


// =====================================
// LOCK BUTTONS
// =====================================

const lockVaultBtn =
    document.getElementById("lockVaultBtn");

const settingsLockBtn =
    document.getElementById("settingsLockBtn");

if (lockVaultBtn) {

    lockVaultBtn.addEventListener(
        "click",
        lockVault
    );
}

if (settingsLockBtn) {

    settingsLockBtn.addEventListener(
        "click",
        lockVault
    );
}


// =====================================
// MASTER PASSWORD SHOW / HIDE
// =====================================

if (toggleMasterPassword && masterPasswordInput) {

    toggleMasterPassword.addEventListener(
        "click",
        function() {

            if (masterPasswordInput.type === "password") {

                masterPasswordInput.type = "text";

                toggleMasterPassword.textContent = "🙈";

            } else {

                masterPasswordInput.type = "password";

                toggleMasterPassword.textContent = "👁️";
            }
        }
    );
}


// =====================================
// START APPLICATION
// =====================================

checkVaultStatus();

if (localStorage.getItem(STORAGE_KEY)) {

    accountName =
        localStorage.getItem(ACCOUNT_NAME_KEY) ||
        localStorage.getItem(USER_NAME_KEY) || "";
}
