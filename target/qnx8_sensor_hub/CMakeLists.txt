cmake_minimum_required(VERSION 3.20)
project(qnx8_sensor_hub VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

# QNX 8.0 Neutrino requires linking slog2 for slog2_register/slog2f
set(QNX_RT_LIBS slog2)

add_executable(sensor_server src/sensor_server.c)
target_link_libraries(sensor_server PRIVATE ${QNX_RT_LIBS})

add_executable(sensor_client src/sensor_client.c)
target_link_libraries(sensor_client PRIVATE ${QNX_RT_LIBS})

add_executable(priority_inversion_demo src/priority_inversion_demo.c)
target_link_libraries(priority_inversion_demo PRIVATE ${QNX_RT_LIBS})

install(TARGETS sensor_server sensor_client priority_inversion_demo
        RUNTIME DESTINATION bin)
