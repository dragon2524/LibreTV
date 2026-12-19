// Tailwind 静态样式回退
// 预编译的 css/tailwind.build.css 正常情况下会命中缓存、体积仅 ~31KB；
// 若该文件缺失或加载失败（例如旧版本升级残留），这里自动退回运行时版本，避免页面样式崩坏。
(function () {
    function tailwindReady() {
        var probe = document.createElement('div');
        probe.className = 'flex';
        probe.style.position = 'absolute';
        probe.style.left = '-9999px';
        probe.style.top = '0';
        document.body.appendChild(probe);
        var display = window.getComputedStyle(probe).display;
        probe.parentNode && probe.parentNode.removeChild(probe);
        return display === 'flex';
    }

    function loadRuntime() {
        if (window.__tailwindRuntimeLoading) return;
        window.__tailwindRuntimeLoading = true;
        var script = document.createElement('script');
        script.src = 'libs/tailwindcss.min.js';
        script.onload = function () {
            console.warn('Tailwind 静态样式未生效，已回退到运行时版本');
        };
        document.head.appendChild(script);
    }

    function check() {
        try {
            if (!tailwindReady()) {
                loadRuntime();
            }
        } catch (e) {
            loadRuntime();
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', check, { once: true });
    } else {
        check();
    }
})();
