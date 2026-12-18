// PWA 注册
if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
        // 使用相对路径，兼容部署在子目录的场景
        navigator.serviceWorker.register('service-worker.js').catch((error) => {
            console.warn('Service Worker 注册失败:', error);
        });
    });
}
