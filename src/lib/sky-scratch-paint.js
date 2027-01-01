/**
 * sky 绘图引擎包装
 * ---------------------------------------------------------------------------
 * skyeditor-paint 自研引擎暂无公开仓库，按要求统一改用上游
 * SKY-Editor/scratch-paint 的实现（与 scratch-paint 依赖同源）。
 * 这里直接复用 tw-scratch-paint 的延迟加载与 reducer 适配，保持两个引擎行为一致。
 */
export {default, ScratchPaintReducer} from './tw-scratch-paint';
