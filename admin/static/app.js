(function () {
    "use strict";

    var state = {
        me: {
            username: window.CHROME_REMOTE_USER || "",
            role: window.CHROME_REMOTE_ROLE || "operator",
            permissions: window.CHROME_REMOTE_PERMS || {}
        },
        accounts: [],
        smb: null,
        users: [],
        pendingStatus: {},
        settings: {},
        currentEdsUser: null,
        pollTimer: null
    };

    function isAdmin() {
        return state.me.role === "admin";
    }

    function hasPerm(perm) {
        if (isAdmin()) return true;
        return !!(state.me.permissions && state.me.permissions[perm]);
    }

    function $(id) {
        return document.getElementById(id);
    }

    function showToast(message, isError) {
        var container = $("toast-container");
        var el = document.createElement("div");
        el.className = "toast " + (isError ? "toast-err" : "toast-ok");
        el.textContent = message;
        container.appendChild(el);
        window.setTimeout(function () {
            el.remove();
        }, 4200);
    }

    function openModal(id) {
        $(id).classList.remove("hidden");
    }

    function closeModal(id) {
        $(id).classList.add("hidden");
    }

    function generateRandomPass(len) {
        var chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        var out = "";
        for (var i = 0; i < (len || 12); i++) {
            out += chars.charAt(Math.floor(Math.random() * chars.length));
        }
        return out;
    }

    async function apiFetch(url, options) {
        var opts = options || {};
        opts.cache = "no-store";
        opts.headers = Object.assign({ "Accept": "application/json" }, opts.headers || {});
        var resp = await fetch(url, opts);
        if (resp.status === 401) {
            window.location.href = "/admin/login";
            throw new Error("Требуется авторизация");
        }
        var data = await resp.json().catch(function () { return {}; });
        if (!resp.ok) {
            throw new Error(data.error || ("Ошибка HTTP " + resp.status));
        }
        return data;
    }

    function escapeHtml(str) {
        return String(str || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function statusBadge(status, username) {
        if (username && state.pendingStatus[username]) {
            return '<span class="badge badge-pending">' + escapeHtml(state.pendingStatus[username]) + "</span>";
        }
        if (status === "running") {
            return '<span class="badge badge-running">● Запущен</span>';
        }
        if (status === "exited" || status === "created" || status === "not_created") {
            return '<span class="badge badge-stopped">○ Остановлен</span>';
        }
        return '<span class="badge badge-error">! ' + escapeHtml(status) + "</span>";
    }

    function renderUsers() {
        var tbody = $("users-tbody");
        var q = ($("search-input").value || "").trim().toLowerCase();
        var filtered = state.users.filter(function (u) {
            if (!q) return true;
            return (
                u.username.toLowerCase().indexOf(q) !== -1 ||
                (u.full_name || "").toLowerCase().indexOf(q) !== -1
            );
        });

        if (filtered.length === 0) {
            tbody.innerHTML = '<tr><td colspan="9" class="empty-cell">Пользователей пока нет. Нажмите «+ Добавить пользователя» или «⚡ Создать пачкой».</td></tr>';
            return;
        }

        function formatLastLogin(u) {
            var isoStr = u.last_login_at || "";
            var ipStr = u.last_login_ip || "";
            var ccFlag = u.last_login_country_flag || "";
            var ccName = u.last_login_country_name || u.last_login_country || "";
            var macStr = u.last_login_mac || "";
            if (!isoStr) {
                return '<span class="muted-text" title="Пользователь ещё не входил">—</span>';
            }
            var d = new Date(isoStr);
            if (isNaN(d.getTime())) {
                return '<span class="muted-text">' + escapeHtml(isoStr) + "</span>";
            }
            function pad2(n) { return n < 10 ? "0" + n : "" + n; }
            var datePart = pad2(d.getDate()) + "." + pad2(d.getMonth() + 1) + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes());
            var fullDate = pad2(d.getDate()) + "." + pad2(d.getMonth() + 1) + "." + d.getFullYear() + " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds());
            var diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
            var ago = "";
            if (diffSec < 90) {
                ago = "только что";
            } else if (diffSec < 3600) {
                ago = Math.floor(diffSec / 60) + " мин назад";
            } else if (diffSec < 86400) {
                ago = Math.floor(diffSec / 3600) + " ч назад";
            } else {
                ago = Math.floor(diffSec / 86400) + " дн. назад";
            }
            var tip = "Последний вход: " + fullDate +
                (ipStr ? "\nIP: " + ipStr : "") +
                (ccName ? "\nСтрана: " + ccName : "") +
                (macStr ? "\nMAC: " + macStr : "");
            var ipLine = ipStr
                ? '<div style="font-size:11px;color:#cbd5e1;white-space:nowrap;margin-top:2px;">' +
                    '<code>' + escapeHtml(ipStr) + '</code>' +
                    (ccName ? ' · ' + escapeHtml(ccFlag) + ' ' + escapeHtml(ccName) : "") +
                  "</div>"
                : "";
            var macLine = macStr
                ? '<div style="font-size:10.5px;color:#94a3b8;white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">MAC: ' + escapeHtml(macStr) + "</div>"
                : "";
            return (
                '<div class="last-login-cell" title="' + escapeHtml(tip) + '">' +
                    '<div style="font-size:12.5px;font-weight:500;white-space:nowrap;">' + escapeHtml(datePart) + ' <span style="font-size:11px;color:#94a3b8;font-weight:400;">· ' + escapeHtml(ago) + "</span></div>" +
                    ipLine +
                    macLine +
                "</div>"
            );
        }

        function meterFillClass(pct) {
            if (pct >= 85) return "fill-hot";
            if (pct >= 60) return "fill-warn";
            return "fill-ok";
        }

        tbody.innerHTML = filtered.map(function (u) {
            var isRunning = u.status === "running";
            var memPct = (isRunning && u.mem_limit_mb > 0)
                ? Math.min(100, Math.round((u.mem_used_mb / u.mem_limit_mb) * 100))
                : 0;
            var maxCpuPct = (parseFloat(u.cpus) || 2) * 100;
            var cpuBarPct = isRunning
                ? Math.min(100, Math.round((u.cpu_percent / maxCpuPct) * 100))
                : 0;
            var ramCell = isRunning
                ? (
                    '<div class="cell-meter">' +
                        '<div class="cell-meter-text">' + Math.round(u.mem_used_mb) + ' МБ <span class="cell-meter-sub">(' + memPct + '%)</span></div>' +
                        '<div class="mini-bar"><div class="mini-fill ' + meterFillClass(memPct) + '" style="width:' + memPct + '%"></div></div>' +
                    "</div>"
                )
                : '<span class="muted-text">0 МБ</span>';
            var cpuCell = isRunning
                ? (
                    '<div class="cell-meter">' +
                        '<div class="cell-meter-text">' + u.cpu_percent + '%</div>' +
                        '<div class="mini-bar"><div class="mini-fill ' + meterFillClass(cpuBarPct) + '" style="width:' + cpuBarPct + '%"></div></div>' +
                    "</div>"
                )
                : '<span class="muted-text">0%</span>';
            var edsLabel = "🔑 ЭЦП (" + u.eds_count + ")";
            var expBadge = "";
            if (u.expires_at) {
                if (u.expired) {
                    expBadge = '<div style="margin-top:4px;"><span class="badge badge-danger">⏰ Истёк (' + escapeHtml(u.expires_at) + ")</span></div>";
                } else if (typeof u.days_left === "number" && u.days_left <= 3) {
                    expBadge = '<div style="margin-top:4px;"><span class="badge badge-pending">⏳ До ' + escapeHtml(u.expires_at) + " (ост. " + u.days_left + " дн.)</span></div>";
                } else {
                    expBadge = '<div class="user-fullname" style="margin-top:2px;color:#94a3b8;">📅 До ' + escapeHtml(u.expires_at) + "</div>";
                }
            }
            var showExtSwitch = !!(state.cloudflare && state.cloudflare.configured && hasPerm("edit_users"));
            var isExtOn = !!(u.external_enabled && u.external_host);
            var extSwitchHtml = showExtSwitch
                ? '<label class="ext-toggle-label' + (isExtOn ? " is-on" : "") + '" title="Включить или отключить персональную внешнюю ссылку (Cloudflare DNS)">' +
                    '<input type="checkbox" class="ext-toggle-input js-ext-toggle" data-user="' + escapeHtml(u.username) + '"' + (isExtOn ? " checked" : "") + ">" +
                    '<span class="ext-toggle-slider"></span>' +
                    "<span>🌐 Внешний</span>" +
                  "</label>"
                : "";
            var isDevLockOn = !!u.device_lock_enabled;
            var boundId = u.bound_device_id || "";
            var devLockHtml = "";
            if (hasPerm("edit_users")) {
                var boundTip = boundId
                    ? ("Привязано: " + (u.bound_device_info || boundId) + (u.bound_device_ip ? " (" + u.bound_device_ip + ")" : "") + (u.bound_device_mac ? " MAC: " + u.bound_device_mac : ""))
                    : "При первом входе устройство будет автоматически привязано к учётной записи";
                devLockHtml =
                    '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:4px;">' +
                        '<label class="ext-toggle-label' + (isDevLockOn ? " is-on" : "") + '" title="' + escapeHtml(boundTip) + '" style="margin-top:0;">' +
                            '<input type="checkbox" class="ext-toggle-input js-dev-lock" data-user="' + escapeHtml(u.username) + '"' + (isDevLockOn ? " checked" : "") + ">" +
                            '<span class="ext-toggle-slider"></span>' +
                            "<span>🔒 Устройство</span>" +
                        "</label>" +
                        (boundId
                            ? '<button type="button" class="btn btn-sm btn-danger-outline js-dev-reset" data-user="' + escapeHtml(u.username) + '" title="' + escapeHtml(boundTip) + ' — нажмите, чтобы отвязать устройство" style="padding:2px 8px;font-size:11px;">🔓 Отвязать</button>'
                            : ""
                        ) +
                    "</div>" +
                    (isDevLockOn
                        ? '<div style="font-size:10.5px;color:' + (boundId ? "#86efac" : "#fbbf24") + ';margin-top:2px;">' +
                            (boundId
                                ? "🔒 " + escapeHtml(u.bound_device_info || boundId) + (u.bound_device_mac ? " · " + escapeHtml(u.bound_device_mac) : "")
                                : "⏳ Ждёт первого входа для привязки"
                            ) +
                          "</div>"
                        : ""
                    );
            } else if (isDevLockOn) {
                devLockHtml = '<div style="font-size:11px;color:#86efac;margin-top:3px;">🔒 Привязано к устройству</div>';
            }
            var isWlOn = !!u.whitelist_enabled;
            var wlHtml = hasPerm("edit_users")
                ? '<div style="margin-top:4px;">' +
                    '<label class="ext-toggle-label' + (isWlOn ? " is-on" : "") + '" title="При включении пользователь может открывать ТОЛЬКО сайты из белого списка (и закладки)">' +
                        '<input type="checkbox" class="ext-toggle-input js-wl-toggle" data-user="' + escapeHtml(u.username) + '"' + (isWlOn ? " checked" : "") + ">" +
                        '<span class="ext-toggle-slider"></span>' +
                        "<span>🛡️ Белый список</span>" +
                    "</label>" +
                  "</div>"
                : (isWlOn ? '<div style="font-size:11px;color:#93c5fd;margin-top:3px;">🛡️ Только белый список</div>' : "");
            return (
                "<tr>" +
                    "<td>" +
                        '<div class="user-login">' + escapeHtml(u.username) + "</div>" +
                        '<div class="user-fullname">' + escapeHtml(u.full_name || "Без комментария") + "</div>" +
                        expBadge +
                        extSwitchHtml +
                        devLockHtml +
                        wlHtml +
                    "</td>" +
                    "<td>" + statusBadge(u.status, u.username) + "</td>" +
                    "<td>" + formatLastLogin(u) + "</td>" +
                    "<td>" + ramCell + "</td>" +
                    "<td>" + cpuCell + "</td>" +
                    "<td>" + escapeHtml(u.mem_limit) + " / " + escapeHtml(u.cpus) + " CPU</td>" +
                    "<td>" +
                        (hasPerm("manage_eds")
                            ? '<button type="button" class="btn btn-sm btn-ghost js-eds" data-user="' + escapeHtml(u.username) + '">' + edsLabel + "</button>"
                            : '<span class="muted-text">' + edsLabel + "</span>"
                        ) +
                    "</td>" +
                    "<td>" +
                        '<div class="access-url-row">' +
                            '<code class="access-url-code" title="Нажмите, чтобы выделить">' + escapeHtml(u.access_url) + "</code>" +
                        "</div>" +
                        (u.external_enabled && u.external_host
                            ? '<div class="access-url-row">' +
                                '<a href="' + escapeHtml(u.external_access_url) + '" target="_blank" rel="noopener" style="text-decoration:none;display:inline-flex;align-items:center;gap:4px;" title="Открыть внешнюю ссылку (Cloudflare DNS)">' +
                                  '<span>🌐</span>' +
                                  '<code class="access-url-code" style="color:#6ee7b7;border-color:rgba(52,211,153,0.35);background:rgba(16,185,129,0.12);">' + escapeHtml(u.external_access_url) + "</code>" +
                                "</a>" +
                              "</div>"
                            : ""
                        ) +
                        '<div class="access-url-row">' +
                            '<code class="access-url-code" style="color:#a5b4fc;border-color:rgba(129,140,248,0.28);background:rgba(129,140,248,0.1);" title="Личная папка загрузок Windows (SMB)">📥 ' + escapeHtml(u.dl_smb_win || "") + "</code>" +
                        "</div>" +
                        '<div class="actions-group">' +
                            '<a href="' + escapeHtml(isExtOn ? u.external_access_url : u.access_url) + '" target="_blank" rel="noopener" class="btn btn-sm btn-secondary">Открыть ↗</a>' +
                            '<a href="' + escapeHtml(isExtOn ? u.external_downloads_url : (u.downloads_url || (u.access_url + "downloads/"))) + '" target="_blank" rel="noopener" class="btn btn-sm btn-ghost" title="Открыть веб-папку загрузок по HTTPS (без Samba)">🌐 Загрузки</a>' +
                            '<button type="button" class="btn btn-sm btn-ghost js-copy" data-user="' + escapeHtml(u.username) + '" title="Скопировать ссылку и доступ">📋 Копия</button>' +
                            '<a href="/admin/api/users/' + encodeURIComponent(u.username) + '/config.txt" class="btn btn-sm btn-ghost" title="Скачать .txt файл с доступом">📄 .txt</a>' +
                            (isExtOn
                                ? '<button type="button" class="btn btn-sm btn-ghost js-share-tg" data-user="' + escapeHtml(u.username) + '" title="Отправить доступ в Telegram">✈️ TG</button>' +
                                  '<button type="button" class="btn btn-sm btn-ghost js-share-wa" data-user="' + escapeHtml(u.username) + '" title="Отправить доступ в WhatsApp">💬 WA</button>' +
                                  '<button type="button" class="btn btn-sm btn-ghost js-share-file" data-user="' + escapeHtml(u.username) + '" title="Поделиться файлом .txt (macOS / Safari: Telegram, WhatsApp, AirDrop)">📤</button>'
                                : '<button type="button" class="btn btn-sm btn-ghost js-copy-dl" data-user="' + escapeHtml(u.username) + '" title="Скопировать только личную папку загрузок (SMB)">📥 SMB</button>'
                            ) +
                        "</div>" +
                    "</td>" +
                    "<td>" +
                        '<div class="actions-group">' +
                            (isRunning
                                ? '<button type="button" class="btn btn-sm btn-danger-outline js-action" data-action="stop" data-user="' + escapeHtml(u.username) + '">⏹ Стоп</button>' +
                                  '<button type="button" class="btn btn-sm btn-ghost js-action" data-action="restart" data-user="' + escapeHtml(u.username) + '" title="Перезапустить весь контейнер">↻</button>' +
                                  '<button type="button" class="btn btn-sm btn-secondary js-action" data-action="restart-ncalayer" data-user="' + escapeHtml(u.username) + '" title="Перезапустить только NCALayer (вкладки Chrome не закроются)">🔄 NCALayer</button>'
                                : '<button type="button" class="btn btn-sm btn-success-outline js-action" data-action="start" data-user="' + escapeHtml(u.username) + '">▶ Старт</button>'
                            ) +
                            (hasPerm("edit_users")
                                ? '<button type="button" class="btn btn-sm btn-ghost js-edit" data-user="' + escapeHtml(u.username) + '" title="Редактировать профиль и лимиты">✏️ Изм.</button>'
                                : ""
                            ) +
                            (hasPerm("delete_users")
                                ? '<button type="button" class="btn btn-sm btn-danger-outline js-delete" data-user="' + escapeHtml(u.username) + '" title="Удалить пользователя">🗑</button>'
                                : ""
                            ) +
                        "</div>" +
                    "</td>" +
                "</tr>"
            );
        }).join("");
    }

    async function loadOverview() {
        try {
            var data = await apiFetch("/admin/api/overview");
            if (data.me) state.me = data.me;
            if (data.smb) state.smb = data.smb;
            state.cloudflare = data.cloudflare || {};
            state.users = data.users || [];
            state.settings = data.settings || {};

            $("stat-running").textContent = data.summary.running_users;
            $("stat-total").textContent = data.summary.total_users;

            $("stat-ram").textContent = data.host.ram_used_gb + " / " + data.host.ram_total_gb + " ГБ";
            $("bar-ram").style.width = Math.min(100, data.host.ram_percent) + "%";

            $("stat-cpu").textContent = data.host.cpu_percent + "% (" + data.host.cpu_cores + " яд.)";
            $("bar-cpu").style.width = Math.min(100, data.host.cpu_percent) + "%";

            $("stat-disk").textContent = data.host.disk_used_gb + " / " + data.host.disk_total_gb + " ГБ";
            $("bar-disk").style.width = Math.min(100, data.host.disk_percent) + "%";

            var imgBadge = $("image-badge");
            if (data.image && data.image.updating) {
                imgBadge.className = "badge badge-pending";
                imgBadge.textContent = "⏳ Обновление образа…";
                imgBadge.style.cursor = "default";
            } else if (data.image && data.image.update_available) {
                imgBadge.className = "badge badge-pending";
                imgBadge.textContent = "⬆ Доступно обновление Chrome!";
                imgBadge.style.cursor = hasPerm("manage_settings") ? "pointer" : "default";
                imgBadge.title = "Вышла новая версия базового образа Chrome. Нажмите, чтобы открыть Настройки и обновить.";
            } else if (data.image && data.image.ready) {
                imgBadge.className = "badge badge-running";
                imgBadge.textContent = "✓ Образ актуален (" + data.image.size_mb + " МБ)";
                imgBadge.style.cursor = "default";
                imgBadge.title = data.image.update_checked_at ? ("Проверено: " + data.image.update_checked_at) : "";
            } else {
                imgBadge.className = "badge badge-error";
                imgBadge.textContent = "Образ не собран!";
                imgBadge.style.cursor = "default";
            }

            renderUsers();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    function findUser(username) {
        return state.users.find(function (u) { return u.username === username; });
    }

    function fallbackCopyText(text) {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.top = "0";
        ta.style.left = "-9999px";
        ta.style.fontSize = "16px";
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        try {
            ta.setSelectionRange(0, text.length);
        } catch (_e) {}
        var ok = false;
        try {
            ok = document.execCommand("copy");
        } catch (_e2) {
            ok = false;
        }
        ta.remove();
        return ok;
    }

    function buildUserShareText(u) {
        var host = (state.smb && state.smb.host) ? state.smb.host : window.location.hostname;
        var keysWin = (state.smb && state.smb.win_path) ? state.smb.win_path : ("\\\\" + host + "\\keys");
        var keysMac = (state.smb && state.smb.mac_url) ? state.smb.mac_url : ("smb://" + host + "/keys");
        var dlWin = u.dl_smb_win || ("\\\\" + host + "\\dl_" + u.username);
        var dlMac = u.dl_smb_mac || ("smb://" + host + "/dl_" + u.username);

        var isExtUser = !!(u.external_enabled && u.external_host);
        var lines;
        if (isExtUser) {
            lines = [
                "Доступ к ресурсам компании",
                "Рабочий браузер Chrome + NCALayer (" + u.username + (u.full_name ? " — " + u.full_name : "") + ")",
                "",
                "ИНСТРУКЦИЯ (ПРОЧТИТЕ ПЕРЕД ВХОДОМ):",
                "1. Как войти в браузер:",
                "   • Откройте «Ссылку на браузер» (внизу сообщения) в Chrome, Safari или Edge — в ОБЫЧНОМ окне, НЕ в режиме «Инкогнито».",
                "   • В появившемся окне авторизации введите Логин и Пароль.",
                "   • После входа откроется рабочий Chrome с уже настроенным NCALayer (ставить NCALayer на свой компьютер не нужно). Основные рабочие сайты закреплены на панели закладок.",
                "2. Как забрать скачанные файлы:",
                "   • Всё, что вы скачиваете внутри рабочего браузера, сразу появляется по ссылке «Скачанные файлы (веб)» — откройте её и введите те же Логин и Пароль.",
                "3. Клавиатура и звук:",
                "   • Переключение раскладки (RU/EN) внутри браузера: Alt + Shift.",
                "   • Если нужен звук — откройте панель слева и включите значок динамика.",
                "4. Правила безопасности и ограничения:"
            ];
            if (u.device_lock_enabled) {
                lines.push("   • ПРИВЯЗКА К 1 УСТРОЙСТВУ: при первом входе учётная запись автоматически привязывается к вашему компьютеру и браузеру. Не открывайте ссылку в режиме «Инкогнито» и не очищайте cookie — иначе вход заблокируется. Вход с других компьютеров, телефонов или других браузеров запрещён. Для переноса доступа на другое устройство обратитесь к администратору.");
            } else {
                lines.push("   • Учётная запись персональная — передавать ссылку, логин и пароль третьим лицам запрещено.");
            }
            if (u.whitelist_enabled) {
                lines.push("   • БЕЛЫЙ СПИСОК САЙТОВ: открыт доступ только к разрешённым рабочим ресурсам компании, остальные сайты заблокированы.");
            }
            lines.push("   • Все подключения и посещаемые рабочие страницы фиксируются в журнале безопасности.");
            lines.push("");
            lines.push("ДАННЫЕ ДЛЯ ВХОДА:");
            lines.push("Ссылка на браузер: " + u.external_access_url);
            lines.push("Скачанные файлы (веб): " + u.external_downloads_url);
            lines.push("Логин: " + u.username);
            lines.push("Пароль: " + (u.password || ""));
            if (u.expires_at) {
                lines.push("Доступ действует до: " + u.expires_at);
            }
        } else {
            lines = [
                "Доступ к ресурсам компании",
                "Рабочий браузер Chrome + NCALayer (" + u.username + (u.full_name ? " — " + u.full_name : "") + ")",
                "",
                "ИНСТРУКЦИЯ (ПРОЧТИТЕ ПЕРЕД ВХОДОМ):",
                "1. Как войти в браузер:"
            ];
            if (u.password) {
                lines.push("   • Откройте «Ссылку на браузер» (внизу сообщения) в Chrome, Safari или Edge — в ОБЫЧНОМ окне, НЕ в режиме «Инкогнито» — и введите Логин и Пароль.");
            } else {
                lines.push("   • Просто откройте «Ссылку на браузер» (внизу сообщения) в Chrome, Safari или Edge — в ОБЫЧНОМ окне, НЕ в режиме «Инкогнито» — вход выполняется без пароля.");
            }
            lines.push("   • Внутри уже запущен NCALayer для подписания ЭЦП, основные рабочие сайты закреплены на панели закладок.");
            lines.push("2. Как забрать скачанные файлы и подключить папки:");
            lines.push("   • Через браузер: откройте ссылку «Веб-загрузки (HTTPS)».");
            lines.push("   • Windows: вставьте путь \\\\... в адресную строку Проводника и нажмите Enter (если Windows 11 запросит пароль — логин: keys, пароль: keys).");
            lines.push("   • macOS: Finder → Cmd + K → вставьте smb://... → Подключиться как Гость.");
            lines.push("3. Клавиатура и звук:");
            lines.push("   • Переключение раскладки (RU/EN) внутри браузера: Alt + Shift.");
            lines.push("   • Если нужен звук — откройте панель слева и включите значок динамика.");
            lines.push("4. Правила безопасности и ограничения:");
            if (u.device_lock_enabled) {
                lines.push("   • ПРИВЯЗКА К 1 УСТРОЙСТВУ: при первом входе учётная запись автоматически привязывается к вашему компьютеру и браузеру. Не используйте «Инкогнито» и не очищайте cookie. Вход с других устройств будет заблокирован — для переноса обратитесь к администратору.");
            } else {
                lines.push("   • Учётная запись персональная — передавать ссылку и доступ третьим лицам запрещено.");
            }
            if (u.whitelist_enabled) {
                lines.push("   • БЕЛЫЙ СПИСОК САЙТОВ: открыт доступ только к разрешённым рабочим ресурсам компании, остальные сайты заблокированы.");
            }
            lines.push("   • Все подключения и посещаемые рабочие страницы фиксируются в журнале безопасности.");
            lines.push("");
            lines.push("ДАННЫЕ ДЛЯ ВХОДА:");
            lines.push("Ссылка на браузер: " + u.access_url);
            lines.push("Веб-загрузки (HTTPS): " + (u.downloads_url || (u.access_url + "downloads/")));
            if (u.external_access_url) {
                lines.push("Внешняя ссылка (удалёнка): " + u.external_access_url);
                lines.push("Внешние загрузки (HTTPS): " + u.external_downloads_url);
            }
            if (u.password) {
                lines.push("Логин: " + u.username);
                lines.push("Пароль: " + u.password);
            } else {
                lines.push("Вход: без пароля по ссылке");
            }
            if (u.expires_at) {
                lines.push("Доступ действует до: " + u.expires_at);
            }
            lines.push("");
            lines.push("Личная папка загрузок (сетевая):");
            lines.push("  Windows: " + dlWin);
            lines.push("  macOS:   " + dlMac);
            lines.push("");
            lines.push("Общая папка ключей ЭЦП:");
            lines.push("  Windows: " + keysWin);
            lines.push("  macOS:   " + keysMac);
        }
        return lines.join("\n");
    }

    function copyCredentials(username) {
        var u = findUser(username);
        if (!u) return;
        var text = buildUserShareText(u);

        // Сначала синхронный execCommand (надёжно работает в Safari на самоподписанном HTTPS),
        // а если не сработало — пробуем Clipboard API и prompt как последний резерв.
        if (fallbackCopyText(text)) {
            showToast("Скопирован доступ для " + username);
            return;
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(function () {
                showToast("Скопирован доступ для " + username);
            }).catch(function () {
                window.prompt("Скопируйте доступ (Cmd ⌘+C / Ctrl+C):", text);
            });
            return;
        }
        window.prompt("Скопируйте доступ (Cmd ⌘+C / Ctrl+C):", text);
    }

    function shareToMessenger(username, messenger) {
        var u = findUser(username);
        if (!u) return;
        var text = buildUserShareText(u);
        var primaryUrl = (u.external_enabled && u.external_host) ? u.external_access_url : u.access_url;
        fallbackCopyText(text);
        var targetUrl;
        if (messenger === "tg") {
            targetUrl = "https://t.me/share/url?url=" + encodeURIComponent(primaryUrl) + "&text=" + encodeURIComponent("\n" + text);
        } else {
            targetUrl = "https://wa.me/?text=" + encodeURIComponent(text);
        }
        window.open(targetUrl, "_blank", "noopener");
        showToast("Открыт " + (messenger === "tg" ? "Telegram" : "WhatsApp") + " (текст также скопирован в буфер)");
    }

    async function shareTxtFile(username) {
        var u = findUser(username);
        if (!u) return;
        var text = buildUserShareText(u);
        var filename = "chrome_" + u.username + ".txt";
        var fileObj = null;
        try {
            var resp = await fetch("/admin/api/users/" + encodeURIComponent(u.username) + "/config.txt", { credentials: "same-origin" });
            if (resp.ok) {
                var blob = await resp.blob();
                fileObj = new File([blob], filename, { type: "text/plain" });
            }
        } catch (_e) {}
        if (!fileObj) {
            fileObj = new File(["\ufeff" + text], filename, { type: "text/plain" });
        }

        if (navigator.share) {
            try {
                if (navigator.canShare && navigator.canShare({ files: [fileObj] })) {
                    await navigator.share({
                        title: "Доступ Chrome + NCALayer (" + u.username + ")",
                        text: text,
                        files: [fileObj]
                    });
                    return;
                }
                await navigator.share({
                    title: "Доступ Chrome + NCALayer (" + u.username + ")",
                    text: text
                });
                return;
            } catch (err) {
                if (err && err.name === "AbortError") return;
            }
        }
        // Fallback: скачиваем .txt и копируем текст
        fallbackCopyText(text);
        window.location.href = "/admin/api/users/" + encodeURIComponent(u.username) + "/config.txt";
        showToast("Файл " + filename + " скачан, текст скопирован в буфер");
    }

    function togglePasswordField() {
        var isFree = $("f-passwordless").checked;
        $("f-password-group").style.display = isFree ? "none" : "flex";
    }

    function openCreateUserModal() {
        $("modal-user-title").textContent = "Новый пользователь";
        $("f-mode").value = "create";
        $("f-username").value = "";
        $("f-username").disabled = false;
        $("f-fullname").value = "";
        $("f-passwordless").checked = true;
        $("f-password").value = generateRandomPass(12);
        togglePasswordField();
        if ($("f-expires-at")) $("f-expires-at").value = "";
        if ($("f-external-enabled")) $("f-external-enabled").checked = false;
        if ($("f-external-host-box")) $("f-external-host-box").style.display = "none";
        $("f-start-url").value = state.settings.default_start_url || "";
        $("f-mem").value = state.settings.default_mem_limit || "2g";
        $("f-cpus").value = state.settings.default_cpus || "2.0";
        $("f-shm").value = state.settings.default_shm_size || "1g";
        $("f-start-now").checked = true;
        $("f-start-row").style.display = "flex";
        if ($("f-dl-paths-box")) $("f-dl-paths-box").style.display = "none";
        openModal("modal-user");
    }

    function openEditUserModal(username) {
        var u = findUser(username);
        if (!u) return;
        $("modal-user-title").textContent = "Редактировать: " + username;
        $("f-mode").value = "edit";
        $("f-username").value = u.username;
        $("f-username").disabled = true;
        $("f-fullname").value = u.full_name || "";
        $("f-passwordless").checked = !u.password;
        $("f-password").value = u.password || "";
        togglePasswordField();
        if ($("f-expires-at")) $("f-expires-at").value = u.expires_at || "";
        if ($("f-external-enabled")) $("f-external-enabled").checked = !!u.external_enabled;
        if ($("f-external-host-box")) {
            if (u.external_enabled && u.external_host) {
                $("f-external-host-val").textContent = "https://" + u.external_host + "/" + u.username + "/";
                $("f-external-host-box").style.display = "block";
            } else {
                $("f-external-host-box").style.display = "none";
            }
        }
        $("f-start-url").value = u.start_url || "";
        $("f-mem").value = u.mem_limit || "2g";
        $("f-cpus").value = u.cpus || 2.0;
        $("f-shm").value = u.shm_size || "1g";
        $("f-start-row").style.display = "none";
        if ($("f-dl-paths-box")) {
            $("f-dl-win").textContent = u.dl_smb_win || "";
            $("f-dl-mac").textContent = u.dl_smb_mac || "";
            $("f-dl-paths-box").style.display = "block";
        }
        openModal("modal-user");
    }

    async function submitUserForm(e) {
        e.preventDefault();
        var mode = $("f-mode").value;
        var username = $("f-username").value.trim().toLowerCase();
        if (mode === "create" && (!/^[a-z][a-z0-9._-]{1,23}$/.test(username) || username.indexOf("..") !== -1 || username.endsWith("."))) {
            showToast("Логин должен начинаться с латинской буквы и содержать только a-z, 0-9, ., _ или - (2–24 символа, без «..» и точки в конце).", true);
            $("f-username").focus();
            return;
        }
        var isPasswordless = $("f-passwordless").checked;
        var isExternal = $("f-external-enabled") ? $("f-external-enabled").checked : false;
        var pwdVal = isPasswordless ? "" : $("f-password").value.trim();
        if (isExternal && !pwdVal) {
            showToast("Для внешней ссылки обязателен пароль! Укажите пароль или нажмите 🎲.", true);
            $("f-password").focus();
            return;
        }
        var cpusVal = parseFloat(String($("f-cpus").value || "2").replace(",", "."));
        if (isNaN(cpusVal) || cpusVal < 0.5 || cpusVal > 16) {
            showToast("Лимит CPU должен быть числом от 0.5 до 16.", true);
            $("f-cpus").focus();
            return;
        }
        var payload = {
            username: username,
            full_name: $("f-fullname").value.trim(),
            passwordless: isPasswordless,
            password: pwdVal,
            expires_at: $("f-expires-at") ? $("f-expires-at").value.trim() : "",
            external_enabled: isExternal,
            start_url: $("f-start-url").value.trim(),
            mem_limit: $("f-mem").value.trim() || "2g",
            cpus: cpusVal,
            shm_size: $("f-shm").value.trim() || "1g",
            start: $("f-start-now").checked
        };

        var btn = $("btn-save-user");
        var origBtnText = btn.textContent;
        btn.disabled = true;
        btn.textContent = "⏳ Сохранение…";
        try {
            if (mode === "create") {
                await apiFetch("/admin/api/users", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(payload)
                });
                showToast("Пользователь " + username + " создан!");
            } else {
                await apiFetch("/admin/api/users/" + encodeURIComponent(username), {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(payload)
                });
                showToast("Параметры " + username + " обновлены!");
            }
            closeModal("modal-user");
            await loadOverview();
        } catch (err) {
            showToast(err.message, true);
        } finally {
            btn.disabled = false;
            btn.textContent = origBtnText;
        }
    }

    async function submitBatchForm(e) {
        e.preventDefault();
        var btn = $("btn-run-batch");
        btn.disabled = true;
        try {
            var res = await apiFetch("/admin/api/users/batch", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    prefix: $("b-prefix").value.trim(),
                    start_num: parseInt($("b-start").value, 10),
                    count: parseInt($("b-count").value, 10),
                    mem_limit: $("b-mem").value.trim(),
                    cpus: parseFloat($("b-cpus").value),
                    passwordless: $("b-passwordless").checked,
                    start: $("b-start-now").checked
                })
            });
            showToast("Создано пользователей: " + (res.created ? res.created.length : 0));
            closeModal("modal-batch");
            await loadOverview();
        } catch (err) {
            showToast(err.message, true);
        } finally {
            btn.disabled = false;
        }
    }

    async function runUserAction(username, action, btnEl) {
        var origText = btnEl ? btnEl.textContent : "";
        var statusMap = {
            "start": "⏳ Запуск…",
            "stop": "⏳ Остановка…",
            "restart": "⏳ Перезапуск…",
            "restart-ncalayer": "⏳ Перезапуск NCALayer…"
        };
        state.pendingStatus[username] = statusMap[action] || "⏳ Выполнение…";
        renderUsers();
        if (btnEl) {
            btnEl.disabled = true;
            btnEl.textContent = "⏳…";
        }
        try {
            await apiFetch("/admin/api/users/" + encodeURIComponent(username) + "/" + action, {
                method: "POST"
            });
            var msg = action === "restart-ncalayer"
                ? ("✓ NCALayer перезапущен для " + username + " (вкладки Chrome сохранены)")
                : ("✓ Выполнено (" + action + ") для " + username);
            showToast(msg);
        } catch (err) {
            showToast(err.message, true);
        } finally {
            delete state.pendingStatus[username];
            if (btnEl) {
                btnEl.disabled = false;
                btnEl.textContent = origText;
            }
            await loadOverview();
        }
    }

    var pendingDeleteUser = null;

    function deleteUser(username) {
        pendingDeleteUser = username;
        $("delete-user-name").textContent = username;
        $("delete-user-wipe").checked = false;
        openModal("modal-delete-user");
    }

    async function confirmDeleteUser() {
        var username = pendingDeleteUser;
        if (!username) return;
        var deleteData = $("delete-user-wipe").checked;
        var btn = $("btn-confirm-delete-user");
        btn.disabled = true;
        btn.textContent = "⏳ Удаление…";
        try {
            await apiFetch(
                "/admin/api/users/" + encodeURIComponent(username) + "?delete_data=" + (deleteData ? "1" : "0"),
                { method: "DELETE" }
            );
            closeModal("modal-delete-user");
            pendingDeleteUser = null;
            showToast("Пользователь " + username + " удалён");
            await loadOverview();
        } catch (err) {
            showToast(err.message, true);
        } finally {
            btn.disabled = false;
            btn.textContent = "🗑 Удалить";
        }
    }

    // ---------- Ключи ЭЦП ----------
    function renderEdsList(files) {
        var list = $("eds-file-list");
        if (!files || files.length === 0) {
            list.innerHTML = '<div class="muted-text">Ключи ещё не загружены.</div>';
            return;
        }
        list.innerHTML = files.map(function (f) {
            var kb = Math.max(1, Math.round(f.size_bytes / 1024));
            return (
                '<div class="eds-item">' +
                    "<span>🔑 " + escapeHtml(f.name) + ' <span class="muted-text">(' + kb + " КБ)</span></span>" +
                    '<button type="button" class="btn btn-sm btn-danger-outline js-del-eds" data-file="' + escapeHtml(f.name) + '">Удалить</button>' +
                "</div>"
            );
        }).join("");
    }

    async function openEdsModal(username) {
        state.currentEdsUser = username;
        $("eds-username").textContent = username;
        $("eds-file-list").innerHTML = '<div class="muted-text">Загрузка списка…</div>';
        openModal("modal-eds");
        try {
            var data = await apiFetch("/admin/api/users/" + encodeURIComponent(username) + "/eds");
            renderEdsList(data.files);
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function uploadEdsFiles(fileList) {
        if (!state.currentEdsUser || !fileList || fileList.length === 0) return;
        var formData = new FormData();
        for (var i = 0; i < fileList.length; i++) {
            formData.append("files", fileList[i]);
        }
        try {
            var data = await apiFetch(
                "/admin/api/users/" + encodeURIComponent(state.currentEdsUser) + "/eds",
                { method: "POST", body: formData }
            );
            renderEdsList(data.files);
            showToast("Загружено файлов: " + (data.saved ? data.saved.length : 0));
            await loadOverview();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function deleteEdsFile(filename) {
        if (!state.currentEdsUser) return;
        try {
            var data = await apiFetch(
                "/admin/api/users/" + encodeURIComponent(state.currentEdsUser) + "/eds/" + encodeURIComponent(filename),
                { method: "DELETE" }
            );
            renderEdsList(data.files);
            showToast("Файл " + filename + " удалён");
            await loadOverview();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    // ---------- Настройки ----------
    function openSettingsModal() {
        $("s-base-url").value = state.settings.public_base_url || "";
        if ($("s-external-url")) $("s-external-url").value = state.settings.external_base_url || "";
        if ($("s-cf-domain")) $("s-cf-domain").value = state.settings.cf_domain || "example.com";
        if ($("s-cf-ip")) $("s-cf-ip").value = state.settings.cf_external_ip || "";
        if ($("s-cf-proxied")) $("s-cf-proxied").checked = state.settings.cf_proxied === "true";
        if ($("s-cf-status")) {
            if (state.cloudflare && state.cloudflare.configured) {
                $("s-cf-status").className = "badge badge-running";
                $("s-cf-status").textContent = "✓ API подключён";
            } else {
                $("s-cf-status").className = "badge badge-error";
                $("s-cf-status").textContent = "API не настроен (.env)";
            }
        }
        if ($("s-bookmark-bar")) $("s-bookmark-bar").checked = state.settings.bookmark_bar_enabled !== "false";
        if ($("s-managed-bookmarks")) $("s-managed-bookmarks").value = state.settings.managed_bookmarks || "";
        if ($("s-whitelist-default")) $("s-whitelist-default").checked = state.settings.whitelist_default_new !== "false";
        if ($("s-allowed-urls")) $("s-allowed-urls").value = state.settings.allowed_urls || "";
        $("s-start-url").value = state.settings.default_start_url || "";
        $("s-mem").value = state.settings.default_mem_limit || "2g";
        $("s-cpus").value = state.settings.default_cpus || "2.0";
        $("s-shm").value = state.settings.default_shm_size || "1g";
        $("s-autostop").checked = state.settings.auto_stop_enabled === "true";
        $("s-autostop-time").value = state.settings.auto_stop_time || "21:00";
        $("s-autoupdate").checked = state.settings.auto_update_enabled !== "false";
        $("s-autoupdate-day").value = state.settings.auto_update_day || "0";
        $("s-autoupdate-time").value = state.settings.auto_update_time || "04:00";
        var lastAt = state.settings.last_update_at || "";
        var lastSt = state.settings.last_update_status || "";
        $("s-last-update").textContent = lastSt
            ? ("Последнее обновление: " + (lastAt ? (lastAt + " — ") : "") + lastSt)
            : "Последнее обновление: ещё не выполнялось";
        openModal("modal-settings");
    }

    async function submitSettingsForm(e) {
        e.preventDefault();
        try {
            await apiFetch("/admin/api/settings", {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    public_base_url: $("s-base-url").value.trim(),
                    external_base_url: $("s-external-url") ? $("s-external-url").value.trim() : "",
                    cf_domain: $("s-cf-domain") ? $("s-cf-domain").value.trim() : "example.com",
                    cf_external_ip: $("s-cf-ip") ? $("s-cf-ip").value.trim() : "",
                    cf_proxied: ($("s-cf-proxied") && $("s-cf-proxied").checked) ? "true" : "false",
                    bookmark_bar_enabled: ($("s-bookmark-bar") && $("s-bookmark-bar").checked) ? "true" : "false",
                    managed_bookmarks: $("s-managed-bookmarks") ? $("s-managed-bookmarks").value : "",
                    whitelist_default_new: ($("s-whitelist-default") && $("s-whitelist-default").checked) ? "true" : "false",
                    allowed_urls: $("s-allowed-urls") ? $("s-allowed-urls").value : "",
                    default_start_url: $("s-start-url").value.trim(),
                    default_mem_limit: $("s-mem").value.trim(),
                    default_cpus: $("s-cpus").value.trim(),
                    default_shm_size: $("s-shm").value.trim(),
                    auto_stop_enabled: $("s-autostop").checked ? "true" : "false",
                    auto_stop_time: $("s-autostop-time").value || "21:00",
                    auto_update_enabled: $("s-autoupdate").checked ? "true" : "false",
                    auto_update_day: $("s-autoupdate-day").value || "0",
                    auto_update_time: $("s-autoupdate-time").value || "04:00"
                })
            });
            showToast("Настройки сохранены");
            closeModal("modal-settings");
            await loadOverview();
        } catch (err) {
            showToast(err.message, true);
        }
    }

    // ---------- Смена собственного пароля и учётки панели ----------
    async function submitMyPassword(e) {
        e.preventDefault();
        var cur = $("mp-current").value;
        var np = $("mp-new").value.trim();
        var cf = $("mp-confirm").value.trim();
        if (np !== cf) {
            showToast("Новые пароли не совпадают!", true);
            return;
        }
        try {
            await apiFetch("/admin/api/me/password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ current_password: cur, new_password: np })
            });
            showToast("Пароль успешно изменён!");
            $("form-my-password").reset();
            closeModal("modal-my-password");
        } catch (err) {
            showToast(err.message, true);
        }
    }

    var PERM_LABELS = {
        create_users: "+ Пользователи",
        edit_users: "Ред. пользователей",
        delete_users: "Удаление",
        manage_eds: "ЭЦП",
        manage_settings: "Настройки",
        manage_accounts: "Учётки панели"
    };

    function formatPermBadges(acc) {
        if (acc.role === "admin") {
            return '<div class="user-fullname" style="margin-top:3px;color:#34d399;">Полный доступ ко всем разделам</div>';
        }
        var p = acc.permissions || {};
        var active = [];
        Object.keys(PERM_LABELS).forEach(function (k) {
            if (p[k]) active.push(PERM_LABELS[k]);
        });
        if (active.length === 0) {
            return '<div class="user-fullname" style="margin-top:3px;">Права: только старт / стоп / перезапуск</div>';
        }
        return '<div class="user-fullname" style="margin-top:3px;color:#93c5fd;">Права: старт/стоп + ' + escapeHtml(active.join(" · ")) + "</div>";
    }

    function renderAccounts(accounts) {
        state.accounts = accounts || [];
        var box = $("accounts-list");
        if (!accounts || accounts.length === 0) {
            box.innerHTML = '<div class="muted-text">Учёток нет</div>';
            return;
        }
        box.innerHTML = accounts.map(function (a) {
            var roleLabel = a.role === "admin"
                ? '<span class="badge badge-running">Администратор</span>'
                : '<span class="badge badge-muted">Дежурный</span>';
            var isSelf = a.username === state.me.username;
            var canManageThis = isAdmin() || a.role !== "admin";
            var pwdLine = a.password
                ? '<div class="user-fullname">Пароль: <code class="access-url-code">' + escapeHtml(a.password) + "</code></div>"
                : '<div class="user-fullname">Пароль: <span class="muted-text">(создан до обновления — нажмите «🔑 Пароль» один раз)</span></div>';
            return (
                '<div class="eds-item">' +
                    "<div>" +
                        "<strong>" + escapeHtml(a.username) + "</strong> " + roleLabel +
                        (a.full_name ? '<div class="user-fullname">' + escapeHtml(a.full_name) + "</div>" : "") +
                        formatPermBadges(a) +
                        pwdLine +
                    "</div>" +
                    '<div class="actions-group">' +
                        (a.password
                            ? '<button type="button" class="btn btn-sm btn-ghost js-acc-copy" data-acc="' + escapeHtml(a.username) + '" data-pwd="' + escapeHtml(a.password) + '" data-role="' + escapeHtml(a.role) + '" title="Скопировать логин и пароль">📋</button>'
                            : ""
                        ) +
                        (canManageThis
                            ? '<button type="button" class="btn btn-sm btn-secondary js-acc-edit" data-acc="' + escapeHtml(a.username) + '" title="Изменить права и роль">⚙️ Права</button>' +
                              '<button type="button" class="btn btn-sm btn-ghost js-acc-pass" data-acc="' + escapeHtml(a.username) + '">🔑 Пароль</button>'
                            : ""
                        ) +
                        (!isSelf && canManageThis
                            ? '<button type="button" class="btn btn-sm btn-danger-outline js-acc-del" data-acc="' + escapeHtml(a.username) + '">🗑</button>'
                            : ""
                        ) +
                    "</div>" +
                "</div>"
            );
        }).join("");
    }

    function openEditAccountModal(username) {
        var acc = (state.accounts || []).find(function (a) { return a.username === username; });
        if (!acc) return;
        $("edit-acc-title").textContent = acc.username;
        $("edit-acc-username").value = acc.username;
        $("edit-acc-fullname").value = acc.full_name || "";
        $("edit-acc-role").value = acc.role || "operator";
        var isSelf = acc.username === state.me.username;
        $("edit-acc-role").disabled = isSelf;
        var perms = acc.permissions || {};
        document.querySelectorAll(".js-edit-perm").forEach(function (cb) {
            cb.checked = !!perms[cb.value];
        });
        syncEditAccRoleUI();
        openModal("modal-edit-account");
    }

    function syncEditAccRoleUI() {
        var isAdm = $("edit-acc-role").value === "admin";
        $("edit-acc-perms-box").style.display = isAdm ? "none" : "block";
        $("edit-acc-admin-note").style.display = isAdm ? "block" : "none";
    }

    async function submitEditAccount(e) {
        e.preventDefault();
        var uname = $("edit-acc-username").value;
        var role = $("edit-acc-role").value;
        var perms = {};
        document.querySelectorAll(".js-edit-perm").forEach(function (cb) {
            perms[cb.value] = cb.checked;
        });
        try {
            await apiFetch("/admin/api/accounts/" + encodeURIComponent(uname), {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    full_name: $("edit-acc-fullname").value.trim(),
                    role: role,
                    permissions: perms
                })
            });
            closeModal("modal-edit-account");
            showToast("Права учётки " + uname + " сохранены!");
            var data = await apiFetch("/admin/api/accounts");
            renderAccounts(data.accounts);
        } catch (err) {
            showToast(err.message, true);
        }
    }

    var lastCreatedAccText = "";

    function showAccountCredsBox(username, password, role) {
        var roleName = role === "admin" ? "Администратор" : "Дежурный";
        var baseUrl = (state.settings && state.settings.public_base_url)
            ? state.settings.public_base_url.replace(/\/+$/, "")
            : window.location.origin;
        var adminUrl = baseUrl + "/admin/";
        var host = (state.smb && state.smb.host) ? state.smb.host : window.location.hostname;
        var keysWin = (state.smb && state.smb.win_path) ? state.smb.win_path : ("\\\\" + host + "\\keys");
        var keysMac = (state.smb && state.smb.mac_url) ? state.smb.mac_url : ("smb://" + host + "/keys");

        lastCreatedAccText =
            "Панель администратора Chrome Remote Hub (" + roleName + ")\n" +
            "Адрес админки: " + adminUrl + "\n" +
            "Логин: " + username + "\n" +
            "Пароль: " + password + "\n\n" +
            "Общая папка ключей ЭЦП:\n" +
            "  Windows: " + keysWin + "\n" +
            "  macOS:   " + keysMac;
        $("account-created-text").textContent = lastCreatedAccText;
        $("account-created-box").style.display = "block";
    }

    async function openAccountsModal() {
        $("account-created-box").style.display = "none";
        $("acc-password").value = generateRandomPass(10);
        openModal("modal-accounts");
        try {
            var data = await apiFetch("/admin/api/accounts");
            renderAccounts(data.accounts);
        } catch (err) {
            showToast(err.message, true);
        }
    }

    async function submitNewAccount(e) {
        e.preventDefault();
        try {
            var uname = $("acc-username").value.trim().toLowerCase();
            var pwd = $("acc-password").value.trim();
            var role = $("acc-role").value;
            var perms = {};
            document.querySelectorAll(".js-new-perm").forEach(function (cb) {
                perms[cb.value] = cb.checked;
            });
            await apiFetch("/admin/api/accounts", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    username: uname,
                    full_name: $("acc-fullname").value.trim(),
                    role: role,
                    password: pwd,
                    permissions: perms
                })
            });
            showAccountCredsBox(uname, pwd, role);
            fallbackCopyText(lastCreatedAccText);
            showToast("Учётка " + uname + " создана! Доступ показан выше и скопирован.");
            $("form-new-account").reset();
            $("acc-password").value = generateRandomPass(10);
            var data = await apiFetch("/admin/api/accounts");
            renderAccounts(data.accounts);
        } catch (err) {
            showToast(err.message, true);
        }
    }

    // ---------- Журнал посещённых страниц и Блеклист ----------
    var historyState = {
        globalBlocked: [],
        userBlocked: {}
    };

    function populateHistoryUserSelects() {
        var histSel = $("hist-user-filter");
        var blSel = $("bl-user-select");
        if (!histSel || !blSel) return;
        var prevHist = histSel.value || "all";
        var prevBl = blSel.value || "";
        var opts = (state.users || []).map(function (u) {
            var label = u.username + (u.full_name ? " (" + u.full_name + ")" : "");
            return '<option value="' + escapeHtml(u.username) + '">' + escapeHtml(label) + "</option>";
        }).join("");
        histSel.innerHTML = '<option value="all">Все пользователи</option>' + opts;
        histSel.value = prevHist;
        if (!histSel.value) histSel.value = "all";

        blSel.innerHTML = opts || '<option value="">Нет пользователей</option>';
        if (prevBl && (state.users || []).some(function (u) { return u.username === prevBl; })) {
            blSel.value = prevBl;
        }
        syncUserBlocklistTextarea();
    }

    function syncUserBlocklistTextarea() {
        var blSel = $("bl-user-select");
        var ta = $("bl-user-text");
        if (!blSel || !ta) return;
        var uname = blSel.value;
        var arr = (historyState.userBlocked && historyState.userBlocked[uname]) || [];
        ta.value = arr.join("\n");
    }

    function isDomainBlocked(domain, list) {
        if (!domain || !list || list.length === 0) return false;
        return list.some(function (entry) {
            return domain === entry || domain.endsWith("." + entry);
        });
    }

    async function loadHistoryData() {
        var tbody = $("history-tbody");
        if (!tbody) return;
        var uFilter = $("hist-user-filter") ? $("hist-user-filter").value : "all";
        var q = $("hist-search") ? $("hist-search").value.trim() : "";
        tbody.innerHTML = '<tr><td colspan="4" class="muted-text" style="text-align:center;padding:18px;">Загрузка журнала…</td></tr>';
        try {
            var url = "/admin/api/history?user=" + encodeURIComponent(uFilter) + "&q=" + encodeURIComponent(q) + "&limit=200";
            var data = await apiFetch(url);
            historyState.globalBlocked = data.global_blocked || [];
            historyState.userBlocked = data.user_blocked || {};
            if ($("bl-global-text")) $("bl-global-text").value = historyState.globalBlocked.join("\n");
            syncUserBlocklistTextarea();

            var items = data.items || [];
            if (items.length === 0) {
                tbody.innerHTML = '<tr><td colspan="4" class="muted-text" style="text-align:center;padding:18px;">Записей в журнале пока нет</td></tr>';
                return;
            }
            tbody.innerHTML = items.map(function (it) {
                var dom = it.domain || "";
                var blkGlobal = isDomainBlocked(dom, historyState.globalBlocked);
                var blkUser = isDomainBlocked(dom, historyState.userBlocked[it.username] || []);
                var actionHtml = "";
                if (blkGlobal) {
                    actionHtml = '<span class="badge badge-danger">🚫 Заблокирован всем</span>';
                } else if (blkUser) {
                    actionHtml =
                        '<span class="badge badge-pending">🚫 Заблокирован (' + escapeHtml(it.username) + ")</span> " +
                        (dom ? '<button type="button" class="btn btn-sm btn-danger-outline js-bl-quick" data-scope="global" data-domain="' + escapeHtml(dom) + '" title="Заблокировать всем пользователям">🚫 Всем</button>' : "");
                } else if (dom) {
                    actionHtml =
                        '<div class="actions-group">' +
                            '<button type="button" class="btn btn-sm btn-danger-outline js-bl-quick" data-scope="global" data-domain="' + escapeHtml(dom) + '" title="Заблокировать домен всем пользователям">🚫 Всем</button>' +
                            '<button type="button" class="btn btn-sm btn-ghost js-bl-quick" data-scope="' + escapeHtml(it.username) + '" data-domain="' + escapeHtml(dom) + '" title="Заблокировать только для ' + escapeHtml(it.username) + '">🚫 ' + escapeHtml(it.username) + "</button>" +
                        "</div>";
                }
                var shortTitle = it.title ? (it.title.length > 65 ? it.title.slice(0, 65) + "…" : it.title) : (dom || it.url);
                var shortUrl = it.url.length > 75 ? it.url.slice(0, 75) + "…" : it.url;
                return (
                    "<tr>" +
                        '<td style="white-space:nowrap;color:#94a3b8;">' + escapeHtml(it.visited_at) + "</td>" +
                        '<td style="white-space:nowrap;"><strong>' + escapeHtml(it.username) + "</strong></td>" +
                        '<td style="white-space:normal;max-width:440px;word-break:break-all;">' +
                            '<div style="font-weight:500;">' + escapeHtml(shortTitle) + "</div>" +
                            '<div class="user-fullname" style="font-size:11.5px;">' + escapeHtml(shortUrl) + "</div>" +
                        "</td>" +
                        "<td>" + actionHtml + "</td>" +
                    "</tr>"
                );
            }).join("");
        } catch (err) {
            tbody.innerHTML = '<tr><td colspan="4" style="color:#f87171;text-align:center;padding:18px;">' + escapeHtml(err.message) + "</td></tr>";
        }
    }

    function openHistoryModal() {
        populateHistoryUserSelects();
        $("tab-panel-history").style.display = "block";
        $("tab-panel-blocklist").style.display = "none";
        $("tab-btn-history").className = "btn btn-primary btn-sm";
        $("tab-btn-blocklist").className = "btn btn-ghost btn-sm";
        openModal("modal-history");
        loadHistoryData();
    }

    // ---------- Инициализация событий ----------
    document.addEventListener("DOMContentLoaded", function () {
        $("btn-refresh").addEventListener("click", loadOverview);
        if ($("btn-smb-share")) $("btn-smb-share").addEventListener("click", function () {
            var host = (state.smb && state.smb.host) ? state.smb.host : window.location.hostname;
            var macUrl = (state.smb && state.smb.mac_url) ? state.smb.mac_url : ("smb://" + host + "/keys");
            var winPath = (state.smb && state.smb.win_path) ? state.smb.win_path : ("\\\\" + host + "\\keys");
            $("smb-mac-input").value = macUrl;
            $("smb-win-input").value = winPath;
            $("btn-open-smb-mac").setAttribute("href", macUrl);
            openModal("modal-smb");
        });
        if ($("btn-copy-smb-mac")) $("btn-copy-smb-mac").addEventListener("click", function () {
            var v = $("smb-mac-input").value;
            if (fallbackCopyText(v)) showToast("Скопировано для macOS: " + v);
        });
        if ($("btn-copy-smb-win")) $("btn-copy-smb-win").addEventListener("click", function () {
            var v = $("smb-win-input").value;
            if (fallbackCopyText(v)) showToast("Скопировано для Windows: " + v);
        });
        if ($("btn-copy-smb-dl-mac")) $("btn-copy-smb-dl-mac").addEventListener("click", function () {
            var v = $("smb-dl-mac-input").value;
            if (fallbackCopyText(v)) showToast("Скопировано для macOS: " + v);
        });
        if ($("btn-copy-smb-dl-win")) $("btn-copy-smb-dl-win").addEventListener("click", function () {
            var v = $("smb-dl-win-input").value;
            if (fallbackCopyText(v)) showToast("Скопировано для Windows: " + v);
        });
        if ($("btn-add-user")) $("btn-add-user").addEventListener("click", openCreateUserModal);
        if ($("btn-batch-add")) $("btn-batch-add").addEventListener("click", function () { openModal("modal-batch"); });
        if ($("image-badge")) $("image-badge").addEventListener("click", function () {
            if (hasPerm("manage_settings") && $("image-badge").classList.contains("badge-pending")) {
                openSettingsModal();
            }
        });
        if ($("btn-check-image-update")) $("btn-check-image-update").addEventListener("click", async function () {
            var btn = $("btn-check-image-update");
            btn.disabled = true;
            btn.textContent = "⏳ Проверка…";
            try {
                var res = await apiFetch("/admin/api/image/check-update", { method: "POST" });
                if (res.update_available) {
                    showToast("⬆ Доступна новая версия образа Chrome! Можно нажать «Обновить образ сейчас».");
                } else if (res.checked) {
                    showToast("✓ Установлена актуальная версия образа Chrome.");
                } else {
                    showToast("Не удалось связаться с реестром lscr.io.", true);
                }
                await loadOverview();
            } catch (err) {
                showToast(err.message, true);
            } finally {
                btn.disabled = false;
                btn.textContent = "🔍 Проверить";
            }
        });
        if ($("btn-settings")) $("btn-settings").addEventListener("click", openSettingsModal);
        if ($("btn-history")) $("btn-history").addEventListener("click", openHistoryModal);
        if ($("tab-btn-history")) $("tab-btn-history").addEventListener("click", function () {
            $("tab-panel-history").style.display = "block";
            $("tab-panel-blocklist").style.display = "none";
            $("tab-btn-history").className = "btn btn-primary btn-sm";
            $("tab-btn-blocklist").className = "btn btn-ghost btn-sm";
        });
        if ($("tab-btn-blocklist")) $("tab-btn-blocklist").addEventListener("click", function () {
            $("tab-panel-history").style.display = "none";
            $("tab-panel-blocklist").style.display = "block";
            $("tab-btn-history").className = "btn btn-ghost btn-sm";
            $("tab-btn-blocklist").className = "btn btn-primary btn-sm";
            syncUserBlocklistTextarea();
        });
        if ($("btn-reload-history")) $("btn-reload-history").addEventListener("click", loadHistoryData);
        if ($("hist-user-filter")) $("hist-user-filter").addEventListener("change", loadHistoryData);
        if ($("hist-search")) $("hist-search").addEventListener("keydown", function (e) {
            if (e.key === "Enter") { e.preventDefault(); loadHistoryData(); }
        });
        if ($("bl-user-select")) $("bl-user-select").addEventListener("change", syncUserBlocklistTextarea);
        if ($("btn-bl-preset-media")) $("btn-bl-preset-media").addEventListener("click", function () {
            var preset = ["youtube.com", "youtu.be", "tiktok.com", "twitch.tv", "rutube.ru", "instagram.com", "vk.com", "kinopoisk.ru"];
            var cur = ($("bl-global-text").value || "").split(/\r?\n/).map(function (s) { return s.trim().toLowerCase(); }).filter(Boolean);
            preset.forEach(function (d) { if (cur.indexOf(d) === -1) cur.push(d); });
            $("bl-global-text").value = cur.join("\n");
        });
        if ($("btn-save-bl-global")) $("btn-save-bl-global").addEventListener("click", async function () {
            try {
                var res = await apiFetch("/admin/api/blocklist", {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ scope: "global", action: "set", urls: $("bl-global-text").value })
                });
                historyState.globalBlocked = res.global_blocked || [];
                historyState.userBlocked = res.user_blocked || {};
                showToast("Глобальный блеклист сохранён и применён ко всем браузерам!");
                loadHistoryData();
            } catch (err) { showToast(err.message, true); }
        });
        if ($("btn-save-bl-user")) $("btn-save-bl-user").addEventListener("click", async function () {
            var uname = $("bl-user-select").value;
            if (!uname) return;
            try {
                var res = await apiFetch("/admin/api/blocklist", {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ scope: uname, action: "set", urls: $("bl-user-text").value })
                });
                historyState.globalBlocked = res.global_blocked || [];
                historyState.userBlocked = res.user_blocked || {};
                showToast("Блеклист для " + uname + " сохранён и применён!");
                loadHistoryData();
            } catch (err) { showToast(err.message, true); }
        });
        if ($("history-tbody")) $("history-tbody").addEventListener("click", async function (e) {
            var btn = e.target.closest(".js-bl-quick");
            if (!btn) return;
            var scope = btn.getAttribute("data-scope");
            var domain = btn.getAttribute("data-domain");
            if (!domain) return;
            var label = scope === "global" ? "ВСЕМ пользователям" : ("пользователю " + scope);
            if (!window.confirm("Заблокировать домен " + domain + " для " + label + "?")) return;
            try {
                var res = await apiFetch("/admin/api/blocklist", {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ scope: scope, action: "add", domain: domain })
                });
                historyState.globalBlocked = res.global_blocked || [];
                historyState.userBlocked = res.user_blocked || {};
                showToast("Домен " + domain + " заблокирован (" + (scope === "global" ? "всем" : scope) + ")!");
                loadHistoryData();
            } catch (err) { showToast(err.message, true); }
        });
        if ($("btn-update-image-now")) $("btn-update-image-now").addEventListener("click", async function () {
            if (!window.confirm("Скачать свежий Chrome + NCALayer, пересобрать образ и мягко пересоздать контейнеры?\n\nВсе профили, вкладки и ключи ЭЦП сохранятся. Займёт ~2–4 минуты.")) return;
            var btn = $("btn-update-image-now");
            btn.disabled = true;
            btn.textContent = "⏳ Обновление запущено…";
            try {
                var res = await apiFetch("/admin/api/image/update", { method: "POST" });
                showToast(res.message || "Обновление образа запущено в фоне!");
                $("s-last-update").textContent = "Выполняется обновление (вручную)…";
            } catch (err) {
                showToast(err.message, true);
                btn.disabled = false;
                btn.textContent = "⬆ Обновить образ сейчас";
            }
        });
        $("btn-my-password").addEventListener("click", function () {
            $("form-my-password").reset();
            openModal("modal-my-password");
        });
        if ($("btn-accounts")) $("btn-accounts").addEventListener("click", openAccountsModal);
        if ($("btn-gen-acc-pass")) $("btn-gen-acc-pass").addEventListener("click", function () {
            $("acc-password").value = generateRandomPass(10);
        });
        if ($("btn-copy-acc-creds")) $("btn-copy-acc-creds").addEventListener("click", function () {
            if (lastCreatedAccText && fallbackCopyText(lastCreatedAccText)) {
                showToast("Логин и пароль скопированы в буфер!");
            } else if (lastCreatedAccText) {
                window.prompt("Скопируйте доступ (Cmd ⌘+C / Ctrl+C):", lastCreatedAccText);
            }
        });
        $("form-my-password").addEventListener("submit", submitMyPassword);
        if ($("form-new-account")) $("form-new-account").addEventListener("submit", submitNewAccount);
        if ($("acc-role")) $("acc-role").addEventListener("change", function () {
            var box = $("acc-new-perms-box");
            if (box) box.style.display = $("acc-role").value === "admin" ? "none" : "block";
        });
        if ($("form-edit-account")) $("form-edit-account").addEventListener("submit", submitEditAccount);
        if ($("edit-acc-role")) $("edit-acc-role").addEventListener("change", syncEditAccRoleUI);
        if ($("accounts-list")) $("accounts-list").addEventListener("click", async function (e) {
            var btn = e.target.closest("button");
            if (!btn) return;
            var acc = btn.getAttribute("data-acc");
            if (btn.classList.contains("js-acc-edit")) {
                openEditAccountModal(acc);
            } else if (btn.classList.contains("js-acc-copy")) {
                showAccountCredsBox(acc, btn.getAttribute("data-pwd") || "", btn.getAttribute("data-role") || "operator");
                if (fallbackCopyText(lastCreatedAccText)) {
                    showToast("Логин и пароль для " + acc + " скопированы!");
                }
            } else if (btn.classList.contains("js-acc-pass")) {
                var suggested = generateRandomPass(10);
                var newPwd = window.prompt("Введите новый пароль для " + acc + " (минимум 6 символов):", suggested);
                if (!newPwd) return;
                try {
                    await apiFetch("/admin/api/accounts/" + encodeURIComponent(acc) + "/password", {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ new_password: newPwd.trim() })
                    });
                    showAccountCredsBox(acc, newPwd.trim(), acc === "admin" ? "admin" : "operator");
                    fallbackCopyText(lastCreatedAccText);
                    showToast("Пароль для " + acc + " обновлён и скопирован!");
                    var refreshed = await apiFetch("/admin/api/accounts");
                    renderAccounts(refreshed.accounts);
                } catch (err) { showToast(err.message, true); }
            } else if (btn.classList.contains("js-acc-del")) {
                if (!window.confirm("Удалить учётку " + acc + "?")) return;
                try {
                    await apiFetch("/admin/api/accounts/" + encodeURIComponent(acc), { method: "DELETE" });
                    showToast("Учётка " + acc + " удалена");
                    var data = await apiFetch("/admin/api/accounts");
                    renderAccounts(data.accounts);
                } catch (err) { showToast(err.message, true); }
            }
        });
        $("btn-gen-pass").addEventListener("click", function () {
            $("f-password").value = generateRandomPass(12);
        });
        document.querySelectorAll(".js-exp-preset").forEach(function (btn) {
            btn.addEventListener("click", function () {
                var days = parseInt(btn.getAttribute("data-days"), 10) || 0;
                if (days <= 0) {
                    $("f-expires-at").value = "";
                    return;
                }
                var dt = new Date();
                dt.setDate(dt.getDate() + days);
                var mm = String(dt.getMonth() + 1).padStart(2, "0");
                var dd = String(dt.getDate()).padStart(2, "0");
                $("f-expires-at").value = dt.getFullYear() + "-" + mm + "-" + dd;
            });
        });
        $("f-passwordless").addEventListener("change", function () {
            if ($("f-passwordless").checked && $("f-external-enabled") && $("f-external-enabled").checked) {
                $("f-external-enabled").checked = false;
                showToast("Внешняя ссылка отключена: для входа снаружи обязателен пароль.");
            }
            togglePasswordField();
        });
        if ($("f-external-enabled")) {
            $("f-external-enabled").addEventListener("change", function () {
                if ($("f-external-enabled").checked && $("f-passwordless").checked) {
                    $("f-passwordless").checked = false;
                    if (!$("f-password").value.trim()) {
                        $("f-password").value = generateRandomPass(12);
                    }
                    togglePasswordField();
                    showToast("Для внешнего доступа включён обязательный пароль.");
                }
            });
        }

        async function runBulkSequential(btnEl, action, targetUsers, rowLabel, donePrefix) {
            if (targetUsers.length === 0) {
                showToast("Нет подходящих контейнеров для действия.");
                return;
            }
            var origText = btnEl.textContent;
            btnEl.disabled = true;
            targetUsers.forEach(function (u) {
                state.pendingStatus[u.username] = "⏳ В очереди…";
            });
            renderUsers();

            var done = 0;
            var failed = 0;
            for (var i = 0; i < targetUsers.length; i++) {
                var uname = targetUsers[i].username;
                state.pendingStatus[uname] = rowLabel;
                btnEl.textContent = "⏳ " + (i + 1) + "/" + targetUsers.length + "…";
                renderUsers();
                try {
                    await apiFetch("/admin/api/users/" + encodeURIComponent(uname) + "/" + action, { method: "POST" });
                    done++;
                } catch (_err) {
                    failed++;
                } finally {
                    delete state.pendingStatus[uname];
                    await loadOverview();
                }
            }
            btnEl.disabled = false;
            btnEl.textContent = origText;
            showToast("✓ " + donePrefix + ": " + done + (failed ? (" (ошибок: " + failed + ")") : ""), failed > 0);
        }

        $("btn-start-all").addEventListener("click", function () {
            if (!window.confirm("Запустить контейнеры ВСЕХ пользователей? Убедитесь, что на сервере достаточно RAM.")) return;
            var targets = state.users.filter(function (u) { return u.status !== "running"; });
            runBulkSequential($("btn-start-all"), "start", targets, "⏳ Запуск…", "Запущено контейнеров");
        });

        $("btn-restart-all").addEventListener("click", function () {
            if (!window.confirm("Перезапустить все запущенные контейнеры пользователей?")) return;
            var targets = state.users.filter(function (u) { return u.status === "running"; });
            runBulkSequential($("btn-restart-all"), "restart", targets, "⏳ Перезапуск…", "Перезапущено контейнеров");
        });

        $("btn-stop-all").addEventListener("click", function () {
            if (!window.confirm("Остановить контейнеры ВСЕХ пользователей?")) return;
            var targets = state.users.filter(function (u) { return u.status === "running"; });
            runBulkSequential($("btn-stop-all"), "stop", targets, "⏳ Остановка…", "Остановлено контейнеров");
        });

        $("search-input").addEventListener("input", renderUsers);
        $("form-user").addEventListener("submit", submitUserForm);
        $("form-batch").addEventListener("submit", submitBatchForm);
        $("form-settings").addEventListener("submit", submitSettingsForm);

        // Переключатель «🌐 Внешний» прямо в строке пользователя
        $("users-tbody").addEventListener("change", async function (e) {
            var cb = e.target.closest(".js-ext-toggle");
            if (!cb) return;
            var username = cb.getAttribute("data-user");
            var wantOn = cb.checked;
            cb.disabled = true;
            state.pendingStatus[username] = wantOn ? "⏳ Включение внешней ссылки…" : "⏳ Отключение внешней ссылки…";
            renderUsers();
            try {
                var res = await apiFetch("/admin/api/users/" + encodeURIComponent(username) + "/external", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ enabled: wantOn })
                });
                if (wantOn) {
                    var extHost = (res.user && res.user.external_host) ? ("https://" + res.user.external_host + "/" + username + "/") : "";
                    var msg = "🌐 Внешняя ссылка создана: " + extHost;
                    if (res.generated_password) {
                        msg += " (сгенерирован пароль: " + res.generated_password + ")";
                    }
                    showToast(msg);
                } else {
                    showToast("Внешняя ссылка для " + username + " отключена и удалена из Cloudflare");
                }
            } catch (err) {
                showToast(err.message, true);
            } finally {
                delete state.pendingStatus[username];
                await loadOverview();
            }
        });

        // Делегирование кликов по таблице пользователей
        $("users-tbody").addEventListener("click", function (e) {
            var btn = e.target.closest("button");
            if (!btn) return;
            var user = btn.getAttribute("data-user");
            if (btn.classList.contains("js-action")) {
                runUserAction(user, btn.getAttribute("data-action"), btn);
            } else if (btn.classList.contains("js-copy")) {
                copyCredentials(user);
            } else if (btn.classList.contains("js-share-tg")) {
                shareToMessenger(user, "tg");
            } else if (btn.classList.contains("js-share-wa")) {
                shareToMessenger(user, "wa");
            } else if (btn.classList.contains("js-share-file")) {
                shareTxtFile(user);
            } else if (btn.classList.contains("js-copy-dl")) {
                var uObj = findUser(user);
                if (uObj) {
                    var dlText = "Личная папка загрузок (" + user + ")\nWindows: " + (uObj.dl_smb_win || "") + "\nmacOS: " + (uObj.dl_smb_mac || "");
                    if (fallbackCopyText(dlText)) {
                        showToast("Скопирована личная папка загрузок для " + user + " (dl_" + user + ")");
                    } else {
                        window.prompt("Личная папка загрузок (" + user + "):", dlText);
                    }
                }
            } else if (btn.classList.contains("js-edit")) {
                openEditUserModal(user);
            } else if (btn.classList.contains("js-delete")) {
                deleteUser(user);
            } else if (btn.classList.contains("js-eds")) {
                openEdsModal(user);
            }
        });

        // Закрытие модалок
        document.querySelectorAll(".modal-close").forEach(function (el) {
            el.addEventListener("click", function () {
                closeModal(el.getAttribute("data-close"));
            });
        });

        $("btn-confirm-delete-user").addEventListener("click", confirmDeleteUser);

        // Загрузка ЭЦП
        var fileInput = $("eds-file-input");
        var dropZone = $("eds-upload-zone");
        $("btn-pick-eds").addEventListener("click", function () { fileInput.click(); });
        fileInput.addEventListener("change", function () {
            uploadEdsFiles(fileInput.files);
            fileInput.value = "";
        });
        dropZone.addEventListener("dragover", function (e) {
            e.preventDefault();
            dropZone.classList.add("dragover");
        });
        dropZone.addEventListener("dragleave", function () {
            dropZone.classList.remove("dragover");
        });
        dropZone.addEventListener("drop", function (e) {
            e.preventDefault();
            dropZone.classList.remove("dragover");
            uploadEdsFiles(e.dataTransfer.files);
        });
        $("eds-file-list").addEventListener("click", function (e) {
            var btn = e.target.closest(".js-del-eds");
            if (!btn) return;
            deleteEdsFile(btn.getAttribute("data-file"));
        });

        // Горячая клавиша Cmd ⌘+K / Ctrl+K для поиска
        document.addEventListener("keydown", function (e) {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
                e.preventDefault();
                $("search-input").focus();
            }
        });

        // --- Привязка устройств и История подключений ---
        async function loadConnectionsModal() {
            var tbody = $("conn-tbody");
            if (!tbody) return;
            var uFilter = $("conn-user-filter") ? $("conn-user-filter").value : "";
            var sFilter = $("conn-status-filter") ? $("conn-status-filter").value : "";
            var qFilter = $("conn-search") ? $("conn-search").value.trim() : "";
            tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Загрузка…</td></tr>';
            try {
                var qs = new URLSearchParams();
                if (uFilter) qs.set("username", uFilter);
                if (sFilter) qs.set("status", sFilter);
                if (qFilter) qs.set("q", qFilter);
                qs.set("limit", "300");
                var data = await apiFetch("/admin/api/connections?" + qs.toString());
                var items = data.items || [];
                if (items.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Записей пока нет.</td></tr>';
                    return;
                }
                function fmtTs(iso) {
                    if (!iso) return "—";
                    var d = new Date(iso);
                    if (isNaN(d.getTime())) return escapeHtml(iso);
                    function p2(n) { return n < 10 ? "0" + n : "" + n; }
                    return p2(d.getDate()) + "." + p2(d.getMonth() + 1) + "." + d.getFullYear() + " " + p2(d.getHours()) + ":" + p2(d.getMinutes()) + ":" + p2(d.getSeconds());
                }
                tbody.innerHTML = items.map(function (it) {
                    var stBadge = it.status === "denied"
                        ? '<span class="badge badge-danger">🚫 Запрещён</span>'
                        : (it.status === "bound"
                            ? '<span class="badge badge-pending">🔒 Привязан</span>'
                            : '<span class="badge badge-running">✅ Разрешён</span>');
                    var countryTxt = (it.country_flag || "") + " " + (it.country_name || it.country_code || "—");
                    var devMeta =
                        '<div><strong>' + escapeHtml(it.device_info || "—") + "</strong></div>" +
                        '<div style="font-size:11px;color:#94a3b8;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">' +
                            escapeHtml(it.device_id || "") +
                            (it.mac ? " · MAC: " + escapeHtml(it.mac) : "") +
                        "</div>" +
                        (it.reason ? '<div style="font-size:11px;color:#fca5a5;">' + escapeHtml(it.reason) + "</div>" : "");
                    var bindBtn = (hasPerm("edit_users") && it.device_id)
                        ? '<button type="button" class="btn btn-sm btn-secondary js-conn-bind"' +
                            ' data-user="' + escapeHtml(it.username) + '"' +
                            ' data-dev-id="' + escapeHtml(it.device_id) + '"' +
                            ' data-dev-info="' + escapeHtml(it.device_info || "") + '"' +
                            ' data-ip="' + escapeHtml(it.ip || "") + '"' +
                            ' data-cc="' + escapeHtml(it.country_code || "") + '"' +
                            ' data-mac="' + escapeHtml(it.mac || "") + '"' +
                            ' title="Разрешить вход только с этого устройства">✅ Привязать</button>'
                        : "—";
                    return (
                        "<tr>" +
                            '<td style="white-space:nowrap;">' + fmtTs(it.created_at) + "</td>" +
                            '<td><strong>' + escapeHtml(it.username) + "</strong></td>" +
                            '<td><div><code>' + escapeHtml(it.ip || "—") + '</code></div><div style="font-size:11.5px;color:#cbd5e1;">' + escapeHtml(countryTxt) + "</div></td>" +
                            "<td>" + devMeta + "</td>" +
                            "<td>" + stBadge + "</td>" +
                            "<td>" + bindBtn + "</td>" +
                        "</tr>"
                    );
                }).join("");
            } catch (err) {
                tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Ошибка загрузки: ' + escapeHtml(err.message) + "</td></tr>";
            }
        }

        if ($("btn-connections")) {
            $("btn-connections").addEventListener("click", function () {
                var sel = $("conn-user-filter");
                if (sel) {
                    var cur = sel.value;
                    sel.innerHTML = '<option value="">Все пользователи</option>' +
                        state.users.map(function (u) {
                            return '<option value="' + escapeHtml(u.username) + '">' + escapeHtml(u.username) + "</option>";
                        }).join("");
                    sel.value = cur;
                }
                openModal("modal-connections");
                loadConnectionsModal();
            });
        }
        if ($("btn-conn-refresh")) $("btn-conn-refresh").addEventListener("click", loadConnectionsModal);
        if ($("conn-user-filter")) $("conn-user-filter").addEventListener("change", loadConnectionsModal);
        if ($("conn-status-filter")) $("conn-status-filter").addEventListener("change", loadConnectionsModal);
        if ($("conn-search")) {
            var connSearchTimer = null;
            $("conn-search").addEventListener("input", function () {
                clearTimeout(connSearchTimer);
                connSearchTimer = setTimeout(loadConnectionsModal, 300);
            });
        }

        // Делегирование событий для переключателей привязки устройства и белого списка сайтов
        document.addEventListener("change", async function (e) {
            var wlChk = e.target.closest ? e.target.closest(".js-wl-toggle") : null;
            if (wlChk) {
                var wUser = wlChk.getAttribute("data-user");
                var wEnabled = !!wlChk.checked;
                wlChk.disabled = true;
                try {
                    await apiFetch("/admin/api/users/" + encodeURIComponent(wUser) + "/whitelist", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ enabled: wEnabled }),
                    });
                    state.users.forEach(function (u) {
                        if (u.username === wUser) u.whitelist_enabled = wEnabled ? 1 : 0;
                    });
                    renderUsers();
                    showToast(wEnabled
                        ? ("Белый список сайтов включён для " + wUser + " (применится за 2–3 сек)")
                        : ("Белый список сайтов отключён для " + wUser));
                    await loadOverview();
                } catch (err) {
                    wlChk.checked = !wEnabled;
                    showToast("Ошибка: " + err.message, true);
                } finally {
                    wlChk.disabled = false;
                }
                return;
            }

            var chk = e.target.closest ? e.target.closest(".js-dev-lock") : null;
            if (!chk) return;
            var uname = chk.getAttribute("data-user");
            var enabled = !!chk.checked;
            chk.disabled = true;
            try {
                var res = await apiFetch("/admin/api/users/" + encodeURIComponent(uname) + "/device-lock", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ enabled: enabled }),
                });
                state.users.forEach(function (u) {
                    if (u.username === uname) {
                        u.device_lock_enabled = enabled ? 1 : 0;
                    }
                });
                renderUsers();
                showToast(enabled
                    ? ("Привязка к устройству включена для " + uname)
                    : ("Привязка к устройству отключена для " + uname));
                await loadOverview();
            } catch (err) {
                chk.checked = !enabled;
                showToast("Ошибка: " + err.message, true);
            } finally {
                chk.disabled = false;
            }
        });

        document.addEventListener("click", async function (e) {
            var resetBtn = e.target.closest ? e.target.closest(".js-dev-reset") : null;
            if (resetBtn) {
                var uname = resetBtn.getAttribute("data-user");
                if (!window.confirm("Сбросить привязанное устройство для «" + uname + "»?\nПри следующем входе к учётке привяжется новое устройство.")) return;
                resetBtn.disabled = true;
                try {
                    await apiFetch("/admin/api/users/" + encodeURIComponent(uname) + "/device-reset", { method: "POST" });
                    showToast("Привязка устройства сброшена для " + uname);
                    await loadOverview();
                } catch (err) {
                    showToast("Ошибка: " + err.message, true);
                } finally {
                    resetBtn.disabled = false;
                }
                return;
            }

            var bindBtn = e.target.closest ? e.target.closest(".js-conn-bind") : null;
            if (bindBtn) {
                var bUser = bindBtn.getAttribute("data-user");
                var bDevId = bindBtn.getAttribute("data-dev-id");
                var bDevInfo = bindBtn.getAttribute("data-dev-info");
                if (!window.confirm("Привязать учётку «" + bUser + "» к устройству " + (bDevInfo || bDevId) + " (" + bDevId + ") и разрешить вход только с него?")) return;
                bindBtn.disabled = true;
                try {
                    await apiFetch("/admin/api/users/" + encodeURIComponent(bUser) + "/device-bind", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            device_id: bDevId,
                            device_info: bDevInfo,
                            ip: bindBtn.getAttribute("data-ip"),
                            country_code: bindBtn.getAttribute("data-cc"),
                            mac: bindBtn.getAttribute("data-mac"),
                        }),
                    });
                    showToast("Устройство " + bDevId + " привязано к " + bUser);
                    await loadOverview();
                    await loadConnectionsModal();
                } catch (err) {
                    showToast("Ошибка: " + err.message, true);
                } finally {
                    bindBtn.disabled = false;
                }
            }
        });

        loadOverview();
        state.pollTimer = window.setInterval(loadOverview, 15000);

        // Регистрация PWA Service Worker и кнопка установки (Chrome / Edge + Safari macOS/iOS)
        if ("serviceWorker" in navigator) {
            navigator.serviceWorker.register("/admin/sw.js", { scope: "/admin/" }).catch(function () {});
        }
        var isStandalone = (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) || window.navigator.standalone === true;
        var isSafari = /^((?!chrome|android).)*safari/i.test(navigator.userAgent);
        var isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent);
        var installBtn = $("btn-install-pwa");
        var deferredInstallPrompt = null;

        if (installBtn) {
            if (isStandalone) {
                installBtn.style.display = "none";
            } else if (isSafari) {
                installBtn.textContent = isIOS ? "📲 На экран «Домой»" : "📲 В Dock (Mac)";
            }
        }

        window.addEventListener("beforeinstallprompt", function (e) {
            e.preventDefault();
            deferredInstallPrompt = e;
            if (installBtn && !isStandalone) {
                installBtn.textContent = "📲 Установить";
                installBtn.style.display = "inline-flex";
            }
        });

        if (installBtn) {
            installBtn.addEventListener("click", async function () {
                if (deferredInstallPrompt) {
                    deferredInstallPrompt.prompt();
                    try { await deferredInstallPrompt.userChoice; } catch (_e) {}
                    deferredInstallPrompt = null;
                    installBtn.style.display = "none";
                } else if (isIOS) {
                    window.alert("Чтобы установить Chrome Hub как приложение на iPhone/iPad:\n\n1. Нажмите кнопку «Поделиться» (квадрат со стрелкой вверх) внизу Safari.\n2. Выберите «На экран «Домой»» → «Добавить».");
                } else {
                    window.alert("Чтобы установить Chrome Hub как приложение на MacBook (Safari):\n\n1. В верхнем меню экрана нажмите «Файл» → «Добавить в Dock…»\n   (или кнопку «Поделиться» ⬆ в панели Safari → «Добавить в Dock…»).\n2. Нажмите «Добавить» — иконка Chrome Hub появится в Dock!");
                }
            });
        }
    });
})();
