// PWA 注册、更新提示与离线降级
if ('serviceWorker' in navigator) {
    const notify = (message, type) => {
        if (typeof window.showToast === 'function') {
            window.showToast(message, type || 'info');
        }
    };

    window.addEventListener('load', () => {
        // 使用相对路径，兼容部署在子目录的场景
        navigator.serviceWorker
            .register('service-worker.js')
            .then((registration) => {
                // 已有新版本在等待激活时直接提示
                if (registration.waiting && navigator.serviceWorker.controller) {
                    notify('发现新版本，刷新页面后生效', 'info');
                }

                registration.addEventListener('updatefound', () => {
                    const newWorker = registration.installing;
                    if (!newWorker) return;
                    newWorker.addEventListener('statechange', () => {
                        // 首次安装不算更新；已有 controller 才说明是版本更新
                        if (newWorker.state === 'installed' && navigator.serviceWorker.controller) {
                            notify('发现新版本，刷新页面后生效', 'info');
                        }
                    });
                });
            })
            .catch((error) => {
                console.warn('Service Worker 注册失败:', error);
            });
    });

    // 离线/恢复在线时给出明确反馈，避免用户以为是站点挂了
    window.addEventListener('offline', () => {
        notify('网络已断开，正在使用离线缓存', 'error');
    });
    window.addEventListener('online', () => {
        notify('网络已恢复', 'success');
    });
}
