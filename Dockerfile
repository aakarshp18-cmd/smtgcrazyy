FROM node:22-alpine
WORKDIR /app
COPY package.json server.js index.html manifest.webmanifest sw.js icon-192.png icon-512.png icon.svg Iced_vanilla_latte_coffee_video_86fd2d07.mp4 Showcasing_iced_coffee_drinks_video_46dc7480.mp4 ./
ENV PORT=3456
ENV DATA_DIR=/app/data
EXPOSE 3456
CMD ["node", "server.js"]
