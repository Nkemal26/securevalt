/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        vault: {
          950: '#050811',
          900: '#0b1120',
          800: '#111a2e',
          700: '#1d2b45',
          500: '#10b981',
          400: '#34d399',
        },
      },
    },
  },
  plugins: [],
};
