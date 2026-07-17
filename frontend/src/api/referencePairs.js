import http from './http'
export const fetchReferencePairs=(params={})=>http.get('/reference-pairs',{params}).then(r=>r.data)
export const fetchReferencePair=(id)=>http.get(`/reference-pairs/${id}`).then(r=>r.data)
export const createReferencePair=(data)=>http.post('/reference-pairs',data).then(r=>r.data)
export const updateReferencePair=(id,data)=>http.put(`/reference-pairs/${id}`,data).then(r=>r.data)
export const deleteReferencePair=(id)=>http.delete(`/reference-pairs/${id}`)
