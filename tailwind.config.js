/** @type {import('tailwindcss').Config} */
module.exports = {
    // 扫描所有页面与脚本，确保运行时拼接进 innerHTML 的类名也能被收集
    content: ['./*.html', './js/**/*.js'],
    theme: {
        extend: {},
    },
    plugins: [],
};
