FROM node:22-alpine
WORKDIR /app
COPY package.json server.js index.html manifest.webmanifest sw.js icon-192.png icon-512.png icon.svg three.min.js founder-aakarsh.png founder-eshan.png founders-banner.png Iced_vanilla_latte_coffee_video_86fd2d07.mp4 WhatsApp_Video_2026-11-29_at_7.54.47_PM.mp4 hot_drinks_showcase.mp4 ./
ENV PORT=3456
ENV DATA_DIR=/app/data
EXPOSE 3456
CMD ["node", "server.js"]
