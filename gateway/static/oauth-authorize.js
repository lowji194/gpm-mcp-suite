document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("auth-form");
  const btn = document.getElementById("submit-btn");
  const statusBox = document.getElementById("status-box");
  const flowInput = document.getElementById("flow_id");
  const csrfInput = document.getElementById("csrf_token");
  const passwordInput = document.getElementById("password");
  const consentInput = document.getElementById("consent");

  if (!form || !btn || !statusBox || !flowInput || !csrfInput || !passwordInput || !consentInput) {
    return;
  }
  if (form.dataset.bound === "1") {
    return;
  }
  form.dataset.bound = "1";

  let inFlight = false;

  function setStatus(kind, text) {
    statusBox.className = "status " + kind;
    statusBox.textContent = text;
  }

  async function handleSubmit(event) {
    if (event) event.preventDefault();
    if (inFlight) return;

    if (!consentInput.checked) {
      setStatus("error", "Bạn phải tích chọn đồng ý cấp quyền trước khi tiếp tục.");
      return;
    }
    if (!passwordInput.value || passwordInput.value.length < 16) {
      setStatus("error", "Mật khẩu phải có ít nhất 16 ký tự.");
      return;
    }

    inFlight = true;
    btn.disabled = true;
    btn.textContent = "Đang xác thực...";
    setStatus("loading", "Đang kiểm tra mật khẩu và tạo mã xác thực...");

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);

    try {
      const res = await fetch("/authorize/submit", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json"
        },
        body: JSON.stringify({
          flow_id: flowInput.value,
          csrf_token: csrfInput.value,
          password: passwordInput.value,
          consent: consentInput.checked ? "yes" : ""
        }),
        signal: controller.signal
      });
      clearTimeout(timeoutId);

      let data = null;
      try {
        data = await res.json();
      } catch (_) {
        data = null;
      }

      if (res.ok && data && data.success && data.redirect_url) {
        btn.textContent = "Đang chuyển hướng...";
        setStatus("success", "Xác thực thành công. Đang chuyển hướng về ChatGPT...");
        window.location.replace(data.redirect_url);
        return;
      }

      const errMsg = (data && data.message) ? data.message : ("Xác thực thất bại (HTTP " + res.status + ").");
      setStatus("error", errMsg);

      if (data && data.error === "authorization_expired") {
        btn.textContent = "Phiên đã hết hạn";
        btn.disabled = true;
        return;
      }

      inFlight = false;
      btn.disabled = false;
      btn.textContent = "Verify and authorize";
    } catch (err) {
      clearTimeout(timeoutId);
      if (err && err.name === "AbortError") {
        setStatus("error", "Yêu cầu xác thực quá thời gian phản hồi. Vui lòng thử lại.");
      } else {
        setStatus("error", "Lỗi kết nối mạng tới máy chủ. Vui lòng kiểm tra mạng và thử lại.");
      }
      inFlight = false;
      btn.disabled = false;
      btn.textContent = "Verify and authorize";
    }
  }

  btn.addEventListener("click", handleSubmit);
  form.addEventListener("submit", handleSubmit);
});
